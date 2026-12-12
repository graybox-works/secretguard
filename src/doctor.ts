// Self-check: whether the scanner can run (trial scan with a freshly assembled decoy), which secrets the secrets file registers, whether they could be committed to git, and whether the project's pre-commit and pre-push hooks are wired to the scan.
// Report and remind only; never changes any git setting. The report contains only names, paths and counts.
import { findAll, maskText } from './detect'
import type { Engine } from './detect'
import { luhn } from './card'
import { pathKey, relTo, showPath, slash } from './paths'
import { Registry } from './registry'
import type { E$, State } from './state'
import { takeoverStatus } from './takeover'
import type { Takeover } from './takeover'

export type Report = { problems: string[]; text: string }


// Decoys are fake values assembled at runtime: their full form appears neither in the repo nor in the report
function decoys(): { name: string; text: string; expect: string }[] {
  const body = 'Q3EGXZ7WNB2MLK5T'
  let card = '453912345678901'
  for (let d = 0; d < 10; d += 1) {
    if (luhn(card + String(d))) {
      card += String(d)
      break
    }
  }
  return [
    { name: '固定格式的密钥', text: `key ${'AK'}${'IA'}${body} end`, expect: 'aws-access-token' },
    { name: '带名字的赋值', text: `api_${'key'} = "k9X2mQ7v${'L4pR8sT1wZ6y'}"`, expect: 'generic-api-key' },
    { name: '私钥块', text: `-----BEGIN RSA ${'PRIVATE'} KEY-----\n${'MIIEowIBAAKCAQEA'.repeat(4)}\n${'x7Kq2Lm9Zr4Tn8Vb'.repeat(4)}\n-----END RSA ${'PRIVATE'} KEY-----`, expect: 'private-key' },
    { name: '连接串里的口令', text: `postgres://app:${'Zx8'}${'kQ2mVb7'}@db.internal:5432/x`, expect: 'url-credentials' },
    { name: '卡号', text: `card ${card} end`, expect: '卡号' },
  ]
}

async function git($: E$, cwd: string, args: string[]): Promise<{ code: number; out: string }> {
  try {
    const r = await $.process.run(['git', ...args], { cwd, timeoutMs: 10000 })
    return { code: r.exitCode, out: r.stdout.trim() }
  } catch {
    return { code: -1, out: '' }
  }
}

// taken: if take-over just ran, bring its result in (the specific reason for a failed hookup is in it)
export async function doctor($: E$, st: State, taken?: Takeover): Promise<Report> {
  const problems: string[] = [...st.problems]
  const lines: string[] = ['secretguard 自检', '']

  // 1. Scanner
  const bad = st.engine.rules.skipped.filter(s => s.why !== '只有 path 没有 regex')
  lines.push(`规则：${st.engine.rules.rules.length} 条通用 + ${st.engine.promptRules.rules.length} 条只用在对话上的；启动读规则和密钥文件用了 ${st.loadMs.toFixed(0)} 毫秒`)
  if (bad.length > 0) problems.push(`有 ${bad.length} 条规则没读进来：${bad.slice(0, 5).map(b => `${b.id}（${b.why}）`).join('、')}`)
  const missed: string[] = []
  for (const d of decoys()) {
    if (!findAll(st.engine, d.text).some(f => f.type === d.expect)) missed.push(d.name)
  }
  const probe: Engine = { ...st.engine, registry: new Registry() }
  const casual = `Tr0ub4dor${'&3x'}`
  probe.registry.add(casual, 'DECOY')
  if (maskText(probe, `the value ${casual} here`).text.includes(casual)) missed.push('登记值整段比对')
  if (findAll(st.engine, 'use {{secret:DECOY_KEY}} and [密钥: generic-api-key, a1b2c3]').length > 0) missed.push('占位符和已遮的被重复认')
  if (missed.length > 0) problems.push(`扫描程序试扫没过：${missed.join('、')} 没认对。在修好之前别指望它拦得住。`)
  else lines.push(`诱饵试扫：${decoys().length + 2} 项全认对`)
  const sample = 'const total = items.reduce((a, b) => a + b.price, 0) // token_count = 42\n'.repeat(1400).slice(0, 100000)
  const t0 = performance.now()
  for (let i = 0; i < 5; i += 1) findAll(st.engine, sample)
  lines.push(`速度：扫 100KB 普通代码约 ${((performance.now() - t0) / 5).toFixed(1)} 毫秒`)

  // 2. Secrets file
  lines.push('', `登记的原值：${st.engine.registry.size} 个（值只在内存里）；占位符能用的名字 ${st.entries.size} 个`)
  let short = 0
  for (const f of st.files) {
    if (f.stamp === '') continue
    short += f.short
    if (f.values.length === 0 && !f.deny) continue
    lines.push(`- ${showPath(st.root, st.home, f.abs, st.win)}：${f.why}，${f.values.length} 个值${f.deny ? '，不许直接读' : '，只遮不拒读'}`)
  }
  if (short > 0) lines.push(`  有 ${short} 个值不到 6 位，没登记（太短的值到处遮会误伤正常内容；这种值请换成长一点的）`)
  lines.push(`新贴进来的密钥存到：${showPath(st.root, st.home, st.storeAbs, st.win)}`)

  // 3. Whether the secrets file could be committed
  const inRepo = (await git($, st.root, ['rev-parse', '--is-inside-work-tree'])).out === 'true'
  if (inRepo) {
    const own = pathKey(`${st.root}/.secretguard/`, st.win)
    for (const f of st.files) {
      if (!f.deny || !f.key.startsWith(`${pathKey(st.root, st.win)}/`) || f.key.startsWith(own)) continue
      const rel = relTo(st.root, f.abs, st.win)
      if (f.stamp !== '' && (await git($, st.root, ['ls-files', '--error-unmatch', '--', rel])).code === 0) {
        problems.push(`${rel} 是密钥文件，但已经被 git 管着（提交过）：用 git rm --cached 把它从 git 里拿掉、加进 .gitignore，里面的密钥应当作废重发`)
      } else if ((await git($, st.root, ['check-ignore', '-q', '--', rel])).code === 1) {
        problems.push(`${rel} 是密钥文件，但没被 git 忽略，可能被提交进去：把它加进 .gitignore`)
      }
    }
  }

  // 4. git: what Claude runs is scanned by the plugin itself; what a person types by hand relies on the take-over project's pre-commit and pre-push hooks (gitleaks)
  lines.push('')
  if (!inRepo) lines.push('git：当前目录不是 git 仓库，提交和推送的检查用不上')
  else {
    lines.push('git：Claude 替你 git commit / git push 之前，secretguard 会先扫（提交扫暂存区，推送扫远端还没有的所有提交）')
    if (taken !== undefined && taken.state === 'failed') {
      for (const p of taken.problems) problems.push(`这个项目的提交前、推送前检查没接上密钥扫描：${p}。人自己在终端敲 git commit / push 不会被扫`)
    } else {
      const s = await takeoverStatus($, st, st.cfg.gitHooks)
      lines.push(...s.lines)
      if (taken !== undefined && taken.how !== '') lines.push(`    接法：${taken.how}`)
      problems.push(...s.problems)
    }
  }

  // 5. On machines managed by an organization, personally installed plugins cannot hear several kinds of content
  try {
    const got = (await $.state.get({ plugin: 'engine', key: 'plugins' } as never)) as { value?: unknown }
    if (JSON.stringify(got.value ?? '').includes('sec-default')) {
      problems.push('这台机器的 Claude Code 由组织管着（加载了内置守卫）：secretguard 作为个人装的插件，兜底那层听不到「@文件 附件」和「设置钩子注入的内容」这两类。要全拦住，请管理员把它装成组织的插件（prependPlugins）')
    }
  } catch {
    // If it cannot be queried, do not report this item
  }

  if (problems.length > 0) {
    lines.push('', `发现 ${problems.length} 个问题：`, ...problems.map(p => `- ${p}`))
  } else lines.push('', '没有发现问题。')
  return { problems, text: lines.join('\n') }
}
