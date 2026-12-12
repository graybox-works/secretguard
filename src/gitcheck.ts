// Checks before a command runs: whether it prints a secret file, whether it commits / pushes with a way of skipping hooks, and whether what is to be committed / pushed contains a secret.
// Returns the reason for refusing (shown to the model, telling it what to do next); returns undefined if there is no problem. The reason contains only file, line number and type, never the value.
import { unwide } from './detect'
import { binaryFiles, formatLeaks, scanPatch, scanWholeFile } from './gitscan'
import type { Leak } from './gitscan'
import { pathKey, resolvePath, showPath, slash, tailOf } from './paths'
import { baseName, commitShape, expandVars, gitCall, globToRegExp, hasGlob, looksLikeGit, pushShape, readCandidates, simples } from './shell'
import type { GitCall, Simple } from './shell'
import { namesIn, secretFileAt } from './state'
import type { E$, State } from './state'

const DIFF = ['-U0', '--no-color', '--no-ext-diff', '--no-textconv']
const BUILTIN = new Set(['add', 'status', 'diff', 'log', 'show', 'fetch', 'pull', 'checkout', 'switch', 'branch', 'merge', 'rebase', 'reset', 'restore', 'stash', 'tag', 'remote', 'clone', 'init', 'config', 'rev-parse', 'rev-list', 'ls-files', 'cat-file', 'worktree', 'cherry-pick', 'revert', 'blame', 'grep', 'mv', 'rm', 'clean', 'describe', 'apply', 'am', 'bisect', 'submodule', 'reflog', 'gc', 'format-patch', 'check-ignore', 'symbolic-ref', 'for-each-ref', 'update-index', 'ls-remote', 'shortlog', 'version', 'help'])

type Git = { ok: boolean; out: string; err: string; cut: boolean }

async function git($: E$, cwd: string, args: string[]): Promise<Git> {
  try {
    const r = await $.process.run(['git', '-c', 'core.quotePath=false', ...args], { cwd, timeoutMs: 60000 })
    return { ok: r.exitCode === 0, out: r.stdout, err: r.stderr, cut: r.isStdoutTruncated }
  } catch (e) {
    return { ok: false, out: '', err: `git 没跑起来：${(e as Error).message}`, cut: false }
  }
}

const notARepo = (err: string): boolean => /not a git repository|不是 git 仓库/i.test(err)
const noCommits = (err: string): boolean => /does not have any commits|unknown revision|bad revision|ambiguous argument 'HEAD'|bad default revision/i.test(err)

// ---- printing secret files ----

async function printsSecretFile($: E$, st: State, cwd: string, s: Simple, command: string): Promise<string | undefined> {
  const said = (rel: string): string =>
    `secretguard：${rel} 是登记的密钥文件，内容不能打出来，这条命令没执行。要用里面的值，在命令里原样写 {{secret:名字}}，执行时会换成真值（可用的名字：${namesIn(st)}）。`
  for (const cand of readCandidates(s)) {
    if (hasGlob(cand)) {
      const re = globToRegExp(pathKey(resolvePath(cwd, cand, st.home, st.win), st.win))
      const hit = st.files.find(f => f.deny && re.test(f.key))
      if (hit !== undefined) return said(showPath(st.root, st.home, hit.abs, st.win))
      continue
    }
    const file = await secretFileAt($, st, cwd, cand)
    if (file !== undefined) return said(showPath(st.root, st.home, file.abs, st.win))
  }
  // The path is built up or hidden in a variable or script: if the full path or the last two segments of a secret file appear in the raw command text and it is a print-type command, refuse as well
  if (s.argv.length > 0 && readCandidates({ argv: [s.argv[0]!, 'x'], env: [], inputs: [] }).length > 0) {
    const text = pathKey(slash(command), st.win)
    for (const f of st.files) {
      if (!f.deny || f.stamp === '') continue
      const tail = pathKey(tailOf(f.abs), st.win)
      if (text.includes(f.key) || (tail.includes('/') && text.includes(tail))) return said(showPath(st.root, st.home, f.abs, st.win))
    }
  }
  return undefined
}

// ---- commit ----

import { isChecked, parseIgnore } from './gitscan'

const leakSaid = (what: string, leaks: Leak[]): string =>
  `secretguard：${what}里有密钥，这条命令没执行。位置（文件:行号:类型）：\n${formatLeaks(leaks)}\n` +
  '把值从文件里拿掉（改成读环境变量或密钥文件），重新 git add 后再来。确实不是密钥的（测试数据、示例），把路径加进项目根 .secretguard.json 的 allowPaths。'

const showArgs = (commit?: string): string[] => ['show', '--format=commit:%H', '-m', '--first-parent', ...DIFF, commit ?? 'HEAD']

// A UTF-16 text file is binary to git, so the patch says nothing about its content. Ask for each binary file again as text;
// what turns out to be UTF-16 is scanned with the NULs dropped, real binaries are left alone.
async function wideLeaks($: E$, st: State, cwd: string, patch: string, base: (commit?: string) => string[]): Promise<Leak[]> {
  const leaks: Leak[] = []
  for (const b of binaryFiles(patch)) {
    if (st.allow(b.file)) continue
    const r = await git($, cwd, [...base(b.commit), '--text', '--', b.file])
    const text = r.ok ? unwide(r.out) : undefined
    if (text !== undefined) leaks.push(...scanPatch(st.engine, text, st.allow))
  }
  return leaks
}

async function untracked($: E$, st: State, cwd: string): Promise<Leak[] | string> {
  const top = await git($, cwd, ['rev-parse', '--show-toplevel'])
  const list = await git($, cwd, ['ls-files', '--others', '--exclude-standard', '--full-name', ':/'])
  if (!top.ok || !list.ok) return notARepo(top.err + list.err) ? [] : `secretguard：列不出没加进 git 的新文件（${(top.err || list.err).trim().slice(0, 200)}），没法扫，这条命令没执行。`
  const repo = slash(top.out.trim())
  const leaks: Leak[] = []
  for (const rel of list.out.split('\n').filter(Boolean).slice(0, 500)) {
    try {
      const stat = await $.fs.stat(`${repo}/${rel}`)
      if (stat.kind !== 'file' || stat.size > 4194304 || stat.size === 0) continue
      leaks.push(...scanWholeFile(st.engine, rel, await $.fs.read(`${repo}/${rel}`), st.allow))
    } catch {
      // skip what cannot be read (binary, locked by another process)
    }
  }
  return leaks
}

async function checkCommit($: E$, st: State, cwd: string, call: GitCall, addedBefore: boolean): Promise<string | undefined> {
  const shape = commitShape(call.args)
  if (call.bypass !== undefined) return `secretguard：这条提交${call.bypass}，不执行。去掉这个写法再提交。`
  if (shape.noVerify) return 'secretguard：提交带了 --no-verify（或 -n），会跳过提交前的检查，不执行。去掉它再提交；检查报的问题要修掉，不绕过去。'
  if (shape.dryRun) return undefined
  const leaks: Leak[] = []
  const staged = await git($, cwd, ['diff', '--cached', ...DIFF])
  if (!staged.ok) {
    if (notARepo(staged.err)) return undefined
    return `secretguard：读不出暂存区（${staged.err.trim().slice(0, 200)}），没法扫，这条提交没执行。`
  }
  leaks.push(...scanPatch(st.engine, staged.out, st.allow), ...await wideLeaks($, st, cwd, staged.out, () => ['diff', '--cached', ...DIFF]))
  // -a, a path given, or a git add earlier in the same command: what goes into this commit is more than what is in the staged changes now, so scan the working tree changes too
  if (shape.all || shape.hasPaths || addedBefore) {
    const work = await git($, cwd, ['diff', ...DIFF])
    if (work.ok) leaks.push(...scanPatch(st.engine, work.out, st.allow), ...await wideLeaks($, st, cwd, work.out, () => ['diff', ...DIFF]))
    else return `secretguard：读不出工作区的改动（${work.err.trim().slice(0, 200)}），没法扫，这条提交没执行。`
    if (addedBefore) {
      const fresh = await untracked($, st, cwd)
      if (typeof fresh === 'string') return fresh
      leaks.push(...fresh)
    }
  }
  const seen = new Set<string>()
  const uniq = leaks.filter(l => {
    const k = `${l.file}:${l.line}:${l.type}`
    if (seen.has(k)) return false
    seen.add(k)
    return true
  })
  return uniq.length > 0 ? leakSaid('要提交的内容', uniq) : undefined
}

// Places in existing commits that a person has checked and listed in .gitleaksignore are let through, and the user is told how many
async function withoutChecked($: E$, cwd: string, leaks: Leak[]): Promise<Leak[]> {
  const top = await git($, cwd, ['rev-parse', '--show-toplevel'])
  if (!top.ok || top.out.trim() === '') return leaks
  let text = ''
  try {
    text = await $.fs.read(`${top.out.trim().replace(/\\/g, '/')}/.gitleaksignore`)
  } catch {
    return leaks
  }
  const list = parseIgnore(text)
  const kept = leaks.filter(l => !isChecked(list, l))
  if (kept.length < leaks.length) $.ui.log(`secretguard：要推的提交里有 ${leaks.length - kept.length} 处是 .gitleaksignore 里登记过的（提交号、文件、行都对得上），按登记放行。`)
  return kept
}

// ---- push ----

async function checkPush($: E$, st: State, cwd: string, call: GitCall | undefined): Promise<string | undefined> {
  const shape = pushShape(call?.args ?? [])
  if (call?.bypass !== undefined) return `secretguard：这条推送${call.bypass}，不执行。去掉这个写法再推。`
  if (shape.noVerify) return 'secretguard：推送带了 --no-verify，会跳过推送前的检查，不执行。去掉它再推。'
  if (shape.dryRun || (shape.isDelete && shape.refs.length === 0)) return undefined
  // commits to push = those present on these refs that no remote has yet
  const revs = shape.wide ? ['--branches', '--tags'] : shape.refs.length > 0 ? shape.refs : ['HEAD']
  let list = await git($, cwd, ['rev-list', '--topo-order', ...revs, '--not', '--remotes'])
  if (!list.ok && !shape.wide && shape.refs.length > 0) list = await git($, cwd, ['rev-list', '--topo-order', 'HEAD', '--not', '--remotes'])
  if (!list.ok) {
    if (notARepo(list.err) || noCommits(list.err)) return undefined
    return `secretguard：列不出要推的提交（${list.err.trim().slice(0, 200)}），没法扫，这条推送没执行。`
  }
  const commits = list.out.split('\n').filter(Boolean)
  const leaks: Leak[] = []
  let unscanned = 0
  const show = (hashes: string[], paths: string[] = []): Promise<Git> =>
    git($, cwd, ['show', '--format=commit:%H', '-m', '--first-parent', ...DIFF, ...hashes, ...(paths.length > 0 ? ['--', ...paths] : [])])
  for (let i = 0; i < commits.length; i += 20) {
    const batch = commits.slice(i, i + 20)
    const all = await show(batch)
    if (all.ok && !all.cut) {
      leaks.push(...scanPatch(st.engine, all.out, st.allow), ...await wideLeaks($, st, cwd, all.out, showArgs))
      continue
    }
    // if a batch is too large (over 4 MiB), go commit by commit; if still too large, go file by file
    for (const hash of batch) {
      const one = await show([hash])
      if (one.ok && !one.cut) {
        leaks.push(...scanPatch(st.engine, one.out, st.allow), ...await wideLeaks($, st, cwd, one.out, showArgs))
        continue
      }
      const names = await git($, cwd, ['show', '--format=', '--name-only', '-m', '--first-parent', hash])
      if (!names.ok) return `secretguard：读不出提交 ${hash.slice(0, 12)} 的内容（${names.err.trim().slice(0, 200)}），没法扫，这条推送没执行。`
      for (const file of [...new Set(names.out.split('\n').filter(Boolean))]) {
        if (st.allow(file)) continue
        const part = await show([hash], [file])
        if (part.ok) leaks.push(...scanPatch(st.engine, part.out, st.allow), ...await wideLeaks($, st, cwd, part.out, showArgs))
        if (!part.ok || part.cut) unscanned += 1
      }
    }
  }
  const left = leaks.length > 0 ? await withoutChecked($, cwd, leaks) : leaks
  if (left.length > 0) {
    return `${leakSaid('要推的提交', left)}\n这些值已经在本地提交历史里了：光删掉文件里的值不够，要改写那几个提交（没推过的可以 git commit --amend 或 git rebase），而且这个密钥应当作废重发。\n核过确实不是密钥、不值得改写历史的（测试假值、文档示例）：在项目根的 .gitleaksignore 里一处写一行「完整提交号:文件:类型:行号」，这里和人手推送都按它放行。`
  }
  if (unscanned > 0) {
    return `secretguard：要推的提交里有 ${unscanned} 个文件的改动超过 4 MiB、扫不完，这条推送没执行。确认它们不含密钥后，把路径加进 .secretguard.json 的 allowPaths 再推。`
  }
  return undefined
}

// git aliases: ci = commit -a and the like; expand to the real subcommand before looking
async function expandAlias($: E$, cwd: string, call: GitCall): Promise<{ call?: GitCall; shell?: string }> {
  if (call.sub === 'commit' || call.sub === 'push' || BUILTIN.has(call.sub)) return { call }
  const r = await git($, cwd, ['config', '--get', `alias.${call.sub}`])
  const alias = r.ok ? r.out.trim() : ''
  if (alias === '') return { call }
  if (alias.startsWith('!')) return { shell: `${alias.slice(1)} ${call.args.join(' ')}` }
  const inner = gitCall({ argv: ['git', ...(simples(alias)[0]?.argv ?? []), ...call.args], env: [], inputs: [] })
  if (inner === undefined) return { call }
  inner.dirs = [...call.dirs, ...inner.dirs]
  if (call.bypass !== undefined) inner.bypass = call.bypass
  return { call: inner }
}

export async function checkShellCommand($: E$, st: State, rawCommand: string, depth = 0): Promise<string | undefined> {
  const command = expandVars(rawCommand)
  let cwd = slash(await $.session.cwd())
  let addedBefore = false
  let sawCommit = false
  let sawPush = false
  for (const s of simples(command)) {
    if (s.argv.length === 0) {
      if (s.inputs.length === 0) continue
    } else {
      const b = baseName(s.argv[0]!)
      if ((b === 'cd' || b === 'pushd' || b === 'set-location' || b === 'sl') && s.argv[1] !== undefined && !s.argv[1].startsWith('-')) {
        cwd = resolvePath(cwd, s.argv[1], st.home, st.win)
        continue
      }
    }
    const printing = await printsSecretFile($, st, cwd, s, command)
    if (printing !== undefined) return printing
    if (s.argv.length === 0) continue
    const b = baseName(s.argv[0]!)
    if (b === 'gh' && s.argv[1] === 'pr' && s.argv[2] === 'create') {
      // gh pr create pushes the branch along the way
      sawPush = true
      const denied = await checkPush($, st, cwd, undefined)
      if (denied !== undefined) return denied
      continue
    }
    const raw = gitCall(s)
    if (raw === undefined) continue
    let gitCwd = cwd
    for (const d of raw.dirs) gitCwd = resolvePath(gitCwd, d, st.home, st.win)
    const expanded = await expandAlias($, gitCwd, raw)
    if (expanded.shell !== undefined) {
      if (depth < 2) {
        const inner = await checkShellCommand($, st, expanded.shell, depth + 1)
        if (inner !== undefined) return inner
      }
      continue
    }
    const call = expanded.call
    if (call === undefined) continue
    if (call.sub === 'add' || (call.sub === 'stage')) addedBefore = true
    else if (call.sub === 'commit') {
      sawCommit = true
      const denied = await checkCommit($, st, gitCwd, call, addedBefore)
      if (denied !== undefined) return denied
    } else if (call.sub === 'push') {
      sawPush = true
      const denied = await checkPush($, st, gitCwd, call)
      if (denied !== undefined) return denied
    }
  }
  // git … commit / push appears literally but was not split out (hidden in a variable, script or an unrecognized wrapper): scan with the widest scope
  if (depth === 0) {
    if (!sawCommit && looksLikeGit(command, 'commit')) {
      if (/--no-verify/.test(command)) return 'secretguard：命令里有 --no-verify，会跳过提交前的检查，不执行。去掉它再来。'
      const denied = await checkCommit($, st, cwd, { sub: 'commit', args: ['-a'], dirs: [] }, true)
      if (denied !== undefined) return denied
    }
    if (!sawPush && looksLikeGit(command, 'push')) {
      if (/--no-verify/.test(command)) return 'secretguard：命令里有 --no-verify，会跳过推送前的检查，不执行。去掉它再来。'
      const denied = await checkPush($, st, cwd, undefined)
      if (denied !== undefined) return denied
    }
  }
  return undefined
}
