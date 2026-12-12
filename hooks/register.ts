// secretguard: secret values never reach the model. Four layers:
//   1. prompt.submit / command.run -- secrets the user pastes in: store them in the secrets file, replace them in the original text with {{secret:name}}, then send
//   2. tool.run (Bash, PowerShell, Read, Grep, Glob, browser and database MCP tools) -- before running: refuse to read secrets files, refuse commits and pushes that carry secrets,
//      replace {{secret:name}} with the real value and run on the model's behalf; after running: mask secrets in the result
//   3. session.append -- safety net: mask once more every line that is about to be recorded into the session and sent to the model (@file attachments, messages from other sessions, results of tools not hooked into tool.run)
//   4. session.start self-check + /secretguard doctor
// Iron rule: nothing said outward (prompts, errors, logs) carries a secret value. Every block that errors out refuses; it never lets through.
import type { Register } from 'claude-code'

import { PLACEHOLDER_RE, findAll, freeName, maskDeep, maskOf, maskText, nameFor, randomLooking, replaceAll } from '../src/detect'
import type { Finding } from '../src/detect'
import { doctor } from '../src/doctor'
import { checkShellCommand } from '../src/gitcheck'
import { relTo, showPath, slash } from '../src/paths'
import { fillBash, fillPowerShell } from '../src/shell'
import { takeover } from '../src/takeover'
import { ambientLeftover } from '../src/registry'
import { GuardError, namesIn, ready, saveSalt, secretFileAt, storeSecrets } from '../src/state'
import type { E$, State } from '../src/state'

const OK_PREFIX = /^\s*secret-ok:/i
const HOWTO =
  '（secretguard）消息里的 {{secret:名字}} 是用户给的密钥，已经存好，真值你看不到。要用它时，在 Bash 命令或 MCP 工具的参数里原样写 {{secret:名字}}，' +
  '执行时会自动换成真值；输出里出现的值会被遮成 [密钥: …]。不要去读密钥文件，不要让用户把值再发一遍。'

const SHELL_TOOLS = new Set(['Bash', 'PowerShell'])

// One sentence attached for the model when a result was masked (the user does not see it): tells it this is not how the file originally looked, and what to do if it needs the value
const maskedNote = (n: number): string =>
  `（secretguard）这次结果里有 ${n} 处密钥已经遮成 [密钥: 类型, 指纹] 或 [卡号: 尾号]，原值没有给你，不要想办法去拿。` +
  '写着「登记值 名字」的，要用时在 Bash 命令或 MCP 工具参数里写 {{secret:名字}}；别的要用，请用户把值直接发到对话里（会自动存好、换成名字）。'

// What to say when preparation fails (rules or config cannot be read): if the cause is one we wrote ourselves, say it plainly; for anything else, only say that an error occurred
async function open($: E$): Promise<State | { why: string }> {
  try {
    return await ready($)
  } catch (err) {
    if (err instanceof GuardError) return { why: `secretguard：${err.message}。` }
    throw err
  }
}

type Trace = { at: string; ms: number; n: number; types?: string[] }
const traces: string[] = []
let traceHead: string | undefined

// Measure the extra time each block costs (recorded only when SECRETGUARD_TRACE is set; records event name, milliseconds, hit count and type, never a value)
async function trace($: E$, rec: Trace): Promise<void> {
  try {
    const path = await $.env.get('SECRETGUARD_TRACE')
    if (path === undefined || path === '') return
    // Keep what was already in the file (recorded by other sessions) and append after it
    if (traceHead === undefined) traceHead = await $.fs.read(path).catch(() => '')
    traces.push(JSON.stringify(rec))
    await $.fs.write(path, `${traceHead}${traces.join('\n')}\n`)
  } catch {
    // Failing to record does not affect the real work
  }
}

// Store the secrets in a piece of text the user typed and replace them with placeholders. Card numbers are not stored (a stored card number must be unreadable), only masked.
async function stash($: E$, st: State, text: string, findings: Finding[], store: boolean): Promise<{ text: string; saved: string[]; reused: string[]; cards: number }> {
  const saved: string[] = []
  const reused: string[] = []
  let cards = 0
  const fresh: { name: string; value: string }[] = []
  const nameOf = new Map<string, string>()
  for (const [name, value] of st.entries) if (!nameOf.has(value)) nameOf.set(value, name)
  const pick = new Map<Finding, string>()
  for (const f of findings) {
    if (f.kind === 'card') {
      cards += 1
      continue
    }
    if (!store) continue
    const known = nameOf.get(f.value)
    if (known !== undefined) {
      pick.set(f, known)
      if (!reused.includes(known) && !saved.includes(known)) reused.push(known)
      continue
    }
    const base = nameFor(text, f)
    // A path or a list of ids under a name that does not say secret is never written to the store file (the next load would take it out again): it is only masked
    if (ambientLeftover(base, f.value)) continue
    const name = freeName(base, n => st.entries.has(n) || fresh.some(x => x.name === n))
    fresh.push({ name, value: f.value })
    nameOf.set(f.value, name)
    pick.set(f, name)
    saved.push(name)
  }
  await storeSecrets($, st, fresh)
  if (findings.length > 0) await saveSalt($, st)
  const out = replaceAll(text, findings, f => {
    const name = pick.get(f)
    return name === undefined ? maskOf(st.engine, f) : `{{secret:${name}}}`
  })
  return { text: out, saved, reused, cards }
}

const told = (st: State, r: { saved: string[]; reused: string[]; cards: number }, masked: number): string => {
  const parts: string[] = []
  const where = showPath(st.root, st.home, st.storeAbs, st.win)
  if (r.saved.length > 0) parts.push(`已存成 ${r.saved.map(n => `{{secret:${n}}}`).join('、')}（在 ${where}）`)
  if (r.reused.length > 0) parts.push(`认出是已登记的 ${r.reused.map(n => `{{secret:${n}}}`).join('、')}`)
  if (r.cards > 0) parts.push(`${r.cards} 个卡号已遮掉`)
  if (masked > 0) parts.push(`${masked} 处密钥已遮掉`)
  return `secretguard：${parts.join('；')}。值没发出去。`
}

// All {{secret:name}} in the arguments (deep search)
function placeholdersIn(value: unknown, into: Set<string>): void {
  if (typeof value === 'string') {
    for (const m of value.matchAll(PLACEHOLDER_RE)) into.add(m[1]!)
  } else if (Array.isArray(value)) {
    for (const v of value) placeholdersIn(v, into)
  } else if (value !== null && typeof value === 'object') {
    for (const v of Object.values(value)) placeholdersIn(v, into)
  }
}

function fillDeep<T>(value: T, st: State): T {
  if (typeof value === 'string') return value.replace(PLACEHOLDER_RE, (_, name: string) => st.entries.get(name) ?? '') as unknown as T
  if (Array.isArray(value)) return value.map(v => fillDeep(v as unknown, st)) as unknown as T
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value)) out[k] = fillDeep(v, st)
    return out as T
  }
  return value
}

async function bashPath($: E$, st: State): Promise<string> {
  const set = await $.env.get('CLAUDE_CODE_GIT_BASH_PATH')
  if (set !== undefined && set !== '') return set
  if (!st.win) return 'bash'
  // On Windows the bash on PATH may be WSL's; find Git Bash from git's own location
  try {
    const r = await $.process.run(['git', '--exec-path'], { timeoutMs: 5000 })
    const root = /^(.*)\/(?:mingw64|mingw32|clangarm64|usr)\/(?:libexec|lib)\/git-core\/?$/i.exec(slash(r.stdout.trim()))?.[1]
    if (root !== undefined) {
      for (const p of [`${root}/bin/bash.exe`, `${root}/usr/bin/bash.exe`]) if (await $.fs.exists(p).catch(() => false)) return p
    }
  } catch {
    // If not found, use the one on PATH
  }
  return 'bash'
}

// Call with placeholders: the input of this step cannot be changed (the engine locks it), so the plugin takes the real value, runs it on the model's behalf, then masks the result and hands it back.
// The real value only goes into the child process / MCP server; it does not go into the transcript, the permission classifier, or other hooks.
async function runFilled($: E$, st: State, tool: string, e: Record<string, unknown>, names: Set<string>): Promise<Record<string, unknown>> {
  const missing = [...names].filter(n => !st.entries.has(n))
  if (missing.length > 0) {
    return { deny: `secretguard：没有叫 ${missing.join('、')} 的密钥，这次调用没执行。已登记的名字：${namesIn(st)}。名字不对就改成对的；确实没有，请用户把值发过来（会自动存好）。` }
  }
  const count = { n: 0, types: [] as string[] }
  if (SHELL_TOOLS.has(tool)) {
    if (e.run_in_background === true) return { deny: 'secretguard：带 {{secret:…}} 的命令不能放后台跑（后台的输出没法先遮再给）。去掉 run_in_background 再来。' }
    const raw = String(e.command ?? '')
    const timeoutMs = Math.min(typeof e.timeout === 'number' && e.timeout > 0 ? e.timeout : 120000, 600000)
    // Bash: the real value goes to the child process through environment variables; it is not spliced into the command text and does not appear on the process command line
    const filled = tool === 'Bash' ? fillBash(raw, name => st.entries.get(name)) : { command: fillPowerShell(raw, name => st.entries.get(name)), env: {} }
    const argv = tool === 'Bash'
      ? [await bashPath($, st), '-c', filled.command]
      : [st.win ? 'powershell.exe' : 'pwsh', '-NoProfile', '-NonInteractive', '-Command', filled.command]
    let r
    try {
      // Run in the session's current directory (follows cd, like the Bash tool)
      r = await $.process.run(argv, { timeoutMs, cwd: await $.session.cwd(), env: filled.env })
    } catch (err) {
      const why = maskText(st.engine, (err as Error).message).text
      return { deny: `secretguard：代为执行这条带密钥的命令时没跑完（${why.slice(0, 300)}）。` }
    }
    const stdout = maskDeep(st.engine, r.stdout, {}, count)
    const stderr = maskDeep(st.engine, r.stderr, {}, count)
    await saveSalt($, st)
    if (r.exitCode !== 0) return { deny: `Exit code ${r.exitCode}\n${[stdout, stderr].filter(Boolean).join('\n')}`.trimEnd() }
    return count.n > 0 ? { result: { stdout, stderr, interrupted: false }, context: [maskedNote(count.n)] } : { result: { stdout, stderr, interrupted: false } }
  }
  const m = /^mcp__(.+?)__(.+)$/.exec(tool)
  if (m === null) {
    return { deny: `secretguard：{{secret:…}} 只能用在 Bash 命令和 MCP 工具的参数里，${tool} 用不了，这次调用没执行。` }
  }
  const { tool: _tool, tool_use_id: _id, agentId: _agent, requestMeta: _meta, ...args } = e
  const res = await $.mcp.call(m[1]!, m[2]!, fillDeep(args, st))
  const blocks = res.content.map(b => {
    if (b.type === 'text' && typeof b.text === 'string') return { type: 'text', text: maskDeep(st.engine, b.text, {}, count) }
    if (b.type === 'image' && typeof b.data === 'string' && typeof b.mimeType === 'string') {
      return { type: 'image', source: { type: 'base64', media_type: b.mimeType, data: b.data } }
    }
    return { type: 'text', text: maskDeep(st.engine, JSON.stringify(b), {}, count) }
  })
  await saveSalt($, st)
  const text = blocks.map(b => ('text' in b ? b.text : '[图片]')).join('\n')
  if (res.isError) return { deny: text === '' ? 'MCP 工具报错了' : text }
  return count.n > 0 ? { result: text, content: blocks, context: [maskedNote(count.n)] } : { result: text, content: blocks }
}

export const register: Register = (on, options) => {
  const mcpPattern = typeof options.mcpTools === 'string' && options.mcpTools !== '' ? options.mcpTools : 'playwright|browser|chrome|puppeteer|selenium|mysql|postgres|pgsql|sqlite|mssql|oracle|mongo|redis|sql|database|db'
  const mcpTools = new RegExp(`^mcp__.*(?:${mcpPattern})`, 'i')

  // ---- 1. What the user typed ----

  on('prompt.submit', async ($, e, next) => {
    if (OK_PREFIX.test(e.text)) return next(e)
    const t0 = performance.now()
    const st = await open($)
    if ('why' in st) return { drop: st.why }
    const findings = findAll(st.engine, e.text, { isPrompt: true })
    if (findings.length === 0) {
      const maybe = e.isMeta === true ? 0 : randomLooking(st.engine, e.text, findings)
      if (maybe > 0) {
        $.ui.log(`secretguard：这句话里有 ${maybe} 处像随机串，没认出是哪种密钥，原样发出去了。要是密钥，写成「密码是 xxx」「token: xxx」这种带名字的再发，就会自动存好。`)
      }
      await trace($, { at: 'prompt.submit', ms: performance.now() - t0, n: 0 })
      return next(e)
    }
    if (e.command !== undefined) {
      // A slash command cannot change the original text at this step; the arguments were already replaced at the command.run step, so if a secret is still here, do not send
      return { drop: 'secretguard：这条斜杠命令里有密钥，这一步没法替换，没发出去。把密钥单独发一句（会自动存成 {{secret:名字}}），再在命令里用那个名字。' }
    }
    // Not typed by the user themselves (sent from another session, task notification): only mask, do not store
    const r = await stash($, st, e.text, findings, e.isMeta !== true)
    $.ui.log(told(st, r, e.isMeta === true ? findings.length - r.cards : 0))
    await trace($, { at: 'prompt.submit', ms: performance.now() - t0, n: findings.length, types: findings.map(f => f.type) })
    const hasNames = r.saved.length + r.reused.length > 0
    return next(hasNames ? { ...e, text: r.text, context: [...(e.context ?? []), HOWTO] } : { ...e, text: r.text })
  }).catch(($, e, next) =>
    next.called ? next(e) : { drop: 'secretguard：检查这句话时出错了，为了不让密钥漏出去，这句没发。重发一次；还不行就跑 /secretguard doctor 看哪里坏了。' })

  on('command.run', async ($, e, next) => {
    if (e.command === 'secretguard' || e.args === '' || OK_PREFIX.test(e.args)) return next(e)
    const st = await open($)
    if ('why' in st) return { text: st.why }
    const findings = findAll(st.engine, e.args, { isPrompt: true })
    if (findings.length === 0) return next(e)
    const r = await stash($, st, e.args, findings, true)
    $.ui.log(told(st, r, 0))
    return next({ ...e, args: r.text })
  }).catch(($, e, next) =>
    next.called ? next(e) : { text: 'secretguard：检查这条命令的参数时出错了，为了不让密钥漏出去，命令没执行。重试一次；还不行跑 /secretguard doctor。' })

  // ---- 2. Tool calls ----

  // MCP tools we cannot watch (names that do not look like browser or database tools): a placeholder in the arguments would not be replaced with the real value, so sending it as is is useless. Block it and explain.
  on('tool.call', { tool: /^mcp__/ }, async ($, e, next) => {
    const tool = String(e.tool)
    if (mcpTools.test(tool)) return next(e)
    const names = new Set<string>()
    placeholdersIn(e, names)
    if (names.size === 0) return next(e)
    const st = await open($)
    if ('why' in st) return { deny: st.why }
    // What was written is not an existing name (e.g. {{secret:NAME}} used as an example in docs): it is just ordinary text, let it through as usual
    if (![...names].some(n => st.entries.has(n))) return next(e)
    return { deny: `secretguard：${tool} 不在 secretguard 看住的工具里，参数里的 {{secret:…}} 不会被换成真值，这次调用没执行。要让这个工具用得上密钥，请用户在 secretguard 的插件设置 mcpTools 里加上它名字里的词。` }
  }).catch(($, e, next) => (next.called ? next(e) : { deny: 'secretguard：检查这次调用时出错了，没执行。重试一次；还不行跑 /secretguard doctor。' }))

  on('tool.run', { tool: ['Bash', 'PowerShell', 'Read', 'Grep', 'Glob', mcpTools] }, async ($, e, next) => {
    const t0 = performance.now()
    const st = await open($)
    if ('why' in st) return { deny: st.why }
    const tool = String(e.tool)
    const input = e as unknown as Record<string, unknown>
    const cwd = slash(await $.session.cwd())

    // Before running
    if (SHELL_TOOLS.has(tool)) {
      const denied = await checkShellCommand($, st, String(input.command ?? ''))
      if (denied !== undefined) return { deny: denied }
    } else if (tool === 'Read' || tool === 'Grep' || tool === 'Glob') {
      const target = tool === 'Read' ? input.file_path : input.path
      if (typeof target === 'string' && target !== '') {
        const file = await secretFileAt($, st, cwd, target)
        if (file !== undefined) {
          return { deny: `secretguard：${showPath(st.root, st.home, file.abs, st.win)} 是登记的密钥文件，内容不给读。要用里面的值，在 Bash 命令或 MCP 工具参数里原样写 {{secret:名字}}，执行时会换成真值（可用的名字：${namesIn(st)}）。` }
        }
      }
    }
    const names = new Set<string>()
    placeholdersIn(SHELL_TOOLS.has(tool) ? input.command : input, names)
    if (names.size > 0) {
      const answered = await runFilled($, st, tool, input, names)
      await trace($, { at: `tool.run ${tool} 代为执行`, ms: performance.now() - t0, n: names.size })
      return answered as never
    }
    const before = performance.now() - t0

    const ran = await next(e)

    // After running
    const t1 = performance.now()
    if (ran.deny !== undefined) return ran
    const count = { n: 0, types: [] as string[] }
    const path = tool === 'Read' && typeof input.file_path === 'string' ? relTo(st.root, slash(input.file_path), st.win) : undefined
    const opts = path === undefined ? {} : { path, rulesOff: st.allow(path) }
    if (ran.isError === true) {
      const text = maskDeep(st.engine, ran.text ?? (typeof ran.result === 'string' ? ran.result : ''), opts, count)
      await trace($, { at: `tool.run ${tool}`, ms: before + performance.now() - t1, n: count.n, types: count.types })
      if (count.n === 0) return ran
      await saveSalt($, st)
      return { deny: text }
    }
    const result = maskDeep(st.engine, ran.result, opts, count)
    await trace($, { at: `tool.run ${tool}`, ms: before + performance.now() - t1, n: count.n, types: count.types })
    if (count.n === 0) return ran
    await saveSalt($, st)
    const answer: Record<string, unknown> = { result, context: [...(ran.context ?? []), maskedNote(count.n)] }
    // After an MCP tool runs, the model reads content: give it the masked text
    if (tool.startsWith('mcp__') && ran.text !== undefined) answer.content = [{ type: 'text', text: maskText(st.engine, ran.text, opts).text }]
    return answer as never
  }).catch(($, e, next) =>
    next.called
      ? { deny: 'secretguard：检查这次调用的结果时出错了，为了不让密钥漏出去，结果没给。命令本身已经执行过，别直接重跑有副作用的命令；跑 /secretguard doctor 看哪里坏了。' }
      : { deny: 'secretguard：检查这次调用时出错了，为了不让密钥漏出去，没执行。重试一次；还不行跑 /secretguard doctor。' })

  // ---- 3. Safety net: every line to be recorded into the session ----

  on('session.append', { door: ['prompt', 'command', 'tool-result', 'tool-message', 'delivery', 'attachment', 'hook-context', 'queue', 'note'] }, async ($, e, next) => {
    const t0 = performance.now()
    const st = await ready($)
    const count = { n: 0, types: [] as string[] }
    const opts = { isPrompt: e.door === 'prompt' || e.door === 'queue' }
    const content = e.message.content.map(block => {
      if (block.type === 'text' && typeof block.text === 'string') {
        const text = maskDeep(st.engine, block.text, opts, count)
        return text === block.text ? block : { ...block, text }
      }
      if (block.type === 'tool_result') {
        const inner = maskDeep(st.engine, block.content, opts, count)
        return inner === block.content ? block : { ...block, content: inner }
      }
      return block
    })
    await trace($, { at: `session.append ${e.door}`, ms: performance.now() - t0, n: count.n, types: count.types })
    if (count.n === 0) return next(e)
    await saveSalt($, st)
    return next({ ...e, message: { ...e.message, content } })
  }).catch(($, e, next) => {
    if (next.called) return next(e)
    // The check is broken: withhold the whole text of this line, so the original does not enter the session
    const held = '[secretguard 检查出错，这段内容已扣下；跑 /secretguard doctor 看哪里坏了]'
    const content = e.message.content.map(block =>
      block.type === 'text' ? { ...block, text: held } : block.type === 'tool_result' ? { ...block, content: held } : block)
    return next({ ...e, message: { ...e.message, content } })
  })

  // ---- 4. Self-check ----

  on('session.start', async ($, e, next) => {
    await $.command.register({
      name: 'secretguard',
      description: 'secretguard 自检：扫描能不能跑、密钥文件登记了哪些、git 的检查有没有接上',
      argumentHint: 'doctor',
    })
    try {
      const st = await ready($, true)
      // Take over this project's pre-commit and pre-push hooks (the first time it unpacks gitleaks from the plugin, one or two seconds; if already set up, nothing is touched)
      const taken = await takeover($, st, await bashPath($, st), st.cfg)
      if (taken.did.length > 0) {
        $.ui.log(`secretguard：${taken.did.join('；')}。${taken.state === 'ok' ? '以后人自己在终端敲 git commit / git push 也会先扫密钥，项目原来的检查照旧跑。不想要：项目根 .secretguard.json 里写 "gitHooks": false。' : ''}`)
      }
      const report = await doctor($, st, taken)
      if (report.problems.length > 0) {
        $.ui.log(`secretguard 自检发现 ${report.problems.length} 个问题（/secretguard doctor 看全部）：\n${report.problems.map(p => `- ${p}`).join('\n')}`)
      }
    } catch (err) {
      $.ui.log(`secretguard 自检没跑起来：${(err as Error).message.slice(0, 200)}。在修好之前，带密钥的内容会被整段扣下。`)
    }
    return next(e)
  })

  on('command.run', { command: 'secretguard' }, async $ => {
    try {
      const st = await ready($, true)
      // The self-check also re-connects whatever was not connected
      const taken = await takeover($, st, await bashPath($, st), st.cfg)
      return { text: (await doctor($, st, taken)).text }
    } catch (err) {
      return { text: `secretguard 自检没跑起来：${(err as Error).message.slice(0, 300)}` }
    }
  })
}
