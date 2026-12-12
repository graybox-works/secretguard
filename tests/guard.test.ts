// Pre-commit / pre-push scanning, the safety net layer, refusing on error, self-check. All fake secrets are assembled at run time.
import { expect, test } from 'claude-code/testing'

import { HOME, ROOT, j, world } from './world'
import type { GitAnswer } from './world'

const GH = j('ghp_', 'x7Kq2Lm9Zr4Tn8Vb3Wc6', 'Yd1Fg5Hj0PsAeRuQ')
const CASUAL = j('Tr0ub4dor', '&3x')
const HASH1 = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678'
const HASH2 = 'b2c3d4e5f60718293a4b5c6d7e8f9012345678a1'

const patch = (file: string, at: number, lines: string[]): string =>
  `diff --git a/${file} b/${file}\nindex 111..222 100644\n--- a/${file}\n+++ b/${file}\n@@ -${at},0 +${at},${lines.length} @@\n${lines.map(l => `+${l}`).join('\n')}\n`

const bashOk = () => ({ result: { stdout: '', stderr: '', interrupted: false } })

test('git commit: scans the staged changes first, refuses if there is a secret, reports file:line:type without the value', async ($, on) => {
  let staged = patch('src/config.ts', 12, ['const a = 1', `const token = "${GH}"`])
  const w = world(on, {
    files: { [`${ROOT}/.env`]: `DB_PASSWORD=${CASUAL}\n` },
    git: (args): GitAnswer | undefined => (args[0] === 'diff' && args.includes('--cached') ? { out: staged } : undefined),
  })
  let ran = 0
  on('tool.run', () => {
    ran += 1
    return bashOk()
  })
  const a = await $.tool.run({ tool: 'Bash', command: 'git commit -m "加配置"', tool_use_id: 't1' })
  expect(a.deny).toContain('src/config.ts:13:github-pat')
  expect(a.deny).not.toContain(GH)
  // A registered casual password: no rule recognizes it, it is matched by its exact value
  staged = patch('deploy/run.sh', 3, [`mysql -u root -p${CASUAL} app`])
  const b = await $.tool.run({ tool: 'Bash', command: 'git -C C:/proj commit -m x', tool_use_id: 't2' })
  expect(b.deny).toContain('deploy/run.sh:3:登记值 DB_PASSWORD')
  expect(b.deny).not.toContain(CASUAL)
  // Anything in a test data directory is not blocked; removed lines do not count
  staged = patch('testdata/tokens.txt', 1, [GH]) + `diff --git a/x.ts b/x.ts\n--- a/x.ts\n+++ b/x.ts\n@@ -3,1 +3,0 @@\n-const token = "${GH}"\n`
  const c = await $.tool.run({ tool: 'Bash', command: 'git commit -m x', tool_use_id: 't3' })
  expect(c.deny).toBeUndefined()
  expect(ran).toBe(1)
  expect(w.said.join('')).not.toContain(GH)
})

test('Commits and pushes that skip the hooks: every form is refused', async ($, on) => {
  world(on, { git: args => (args[0] === 'config' && args[2] === 'alias.yolo' ? { out: 'commit --no-verify\n' } : undefined) })
  let ran = 0
  on('tool.run', () => {
    ran += 1
    return bashOk()
  })
  for (const command of [
    'git commit --no-verify -m x', 'git commit -nm x', 'git commit -m x -n', 'git commit -anm "x"', 'git push --no-verify', 'git push origin main --no-verify',
    'git -c core.hooksPath=/dev/null commit -m x', 'HUSKY=0 git commit -m x', 'cd sub && git commit --no-verify -m x',
    'bash -c "git commit --no-verify -m x"', 'git yolo -m x', 'G=git; $G commit --no-verify -m x',
  ]) {
    const r = await $.tool.run({ tool: 'Bash', command, tool_use_id: 't' })
    expect(r.deny ?? `not refused: ${command}`).toMatch(/跳过|关掉了检查|换掉了检查/)
  }
  expect(ran).toBe(0)
  // -n in other subcommands does not mean "skip the hooks"; --no-verify written inside the commit message does not count either
  for (const command of ['git log -n 5', 'git commit -m "不要用 --no-verify"', 'git push -n', 'git commit --dry-run']) {
    const r = await $.tool.run({ tool: 'Bash', command, tool_use_id: 't' })
    expect(r.deny).toBeUndefined()
  }
})

test('git push: scans every commit the remote does not have yet, not just the last one', async ($, on) => {
  const asked: string[][] = []
  world(on, {
    git: (args): GitAnswer | undefined => {
      asked.push([...args])
      if (args[0] === 'rev-list') return { out: `${HASH1}\n${HASH2}\n` }
      if (args[0] === 'show') return { out: `commit:${HASH1}\n\n${patch('README.md', 1, ['hello'])}commit:${HASH2}\n\n${patch('ci/deploy.yml', 7, [`  token: ${GH}`])}` }
      return undefined
    },
  })
  let ran = 0
  on('tool.run', () => {
    ran += 1
    return bashOk()
  })
  const r = await $.tool.run({ tool: 'Bash', command: 'git push origin main', tool_use_id: 't1' })
  expect(r.deny).toContain(`${HASH2.slice(0, 12)} ci/deploy.yml:7:github-pat`)
  expect(r.deny).toContain('作废')
  expect(r.deny).not.toContain(GH)
  expect(asked.find(a => a[0] === 'rev-list')).toEqual(['rev-list', '--topo-order', 'main', '--not', '--remotes'])
  const pr = await $.tool.run({ tool: 'Bash', command: 'gh pr create --fill', tool_use_id: 't2' })
  expect(pr.deny).toContain('ci/deploy.yml:7:github-pat')
  expect(ran).toBe(0)
})

test('Refuse when it cannot scan: no pass when git fails to read the staged changes', async ($, on) => {
  world(on, { git: args => (args[0] === 'diff' ? { code: 128, err: 'fatal: index file corrupt' } : undefined) })
  on('tool.run', () => bashOk())
  const r = await $.tool.run({ tool: 'Bash', command: 'git commit -m x', tool_use_id: 't1' })
  expect(r.deny).toContain('没法扫')
})

test('Safety net: secrets in lines about to be written to the transcript are masked (@file attachments, messages from other sessions, tool results with no hook attached)', async ($, on) => {
  world(on, { files: { [`${ROOT}/.env`]: `DB_PASSWORD=${CASUAL}\n` } })
  const kept: unknown[] = []
  on('session.append', (_, e, next) => {
    kept.push(e.message)
    return next(e)
  })
  const base = { origin: 'engine', uuid: 'u1' }
  await $.session.append({ ...base, door: 'attachment', message: { type: 'user', role: 'user', content: [{ type: 'text', text: `文件内容：token=${GH}` }] } } as never)
  await $.session.append({
    ...base, door: 'tool-result',
    message: { type: 'user', role: 'user', content: [{ type: 'tool_result', tool_use_id: 'x', content: [{ type: 'text', text: `pw ${CASUAL}` }] }, { type: 'tool_result', tool_use_id: 'y', content: `again ${CASUAL}` }] },
  } as never)
  await $.session.append({ ...base, door: 'delivery', message: { type: 'user', role: 'user', content: [{ type: 'text', text: '没有密钥的一句话' }] } } as never)
  const text = JSON.stringify(kept)
  expect(kept.length).toBe(3)
  expect(text).not.toContain(GH)
  expect(text).not.toContain(CASUAL)
  expect(text).toContain('[密钥: github-pat')
  expect(text).toContain('没有密钥的一句话')
})

test('Refuse on error: when the rules cannot be read, the message is not sent, the tool does not run, and the whole transcript line is held back', async ($, on) => {
  const w = world(on, { breakRules: true })
  let below = 0
  on('prompt.submit', (_, e) => {
    below += 1
    return { text: e.text }
  })
  on('tool.run', () => {
    below += 1
    return bashOk()
  })
  const kept: unknown[] = []
  on('session.append', (_, e, next) => {
    kept.push(e.message)
    return next(e)
  })
  const p = await $.prompt.submit({ wait: false, origin: { kind: 'composer' }, text: `token ${GH}` })
  expect(p.drop).toContain('没发')
  const t = await $.tool.run({ tool: 'Bash', command: 'ls', tool_use_id: 't1' })
  expect(t.deny).toContain('没执行')
  await $.session.append({ origin: 'engine', uuid: 'u', door: 'attachment', message: { type: 'user', role: 'user', content: [{ type: 'text', text: `token ${GH}` }] } } as never)
  expect(below).toBe(0)
  expect(JSON.stringify(kept)).not.toContain(GH)
  expect(JSON.stringify(kept)).toContain('已扣下')
  expect(w.said.join('') + JSON.stringify([p, t])).not.toContain(GH)
})

test('Error while masking a result after the tool ran: the result is withheld', async ($, on) => {
  world(on)
  // A result nested 300 levels deep: the masking step cannot scan it and fails
  let deep: unknown = 'x'
  for (let i = 0; i < 300; i += 1) deep = [deep]
  on('tool.run', () => ({ result: { stdout: '', stderr: '', interrupted: false, extra: deep } as never }))
  const r = await $.tool.run({ tool: 'Bash', command: 'ls', tool_use_id: 't1' })
  expect(r.deny).toContain('结果没给')
})

test('Session start: a self-check problem is reported once, /secretguard doctor shows everything; the report contains no values', async ($, on) => {
  const w = world(on, {
    files: {
      [`${ROOT}/.env`]: `DB_PASSWORD=${CASUAL}\nPIN=1234\n`,
      [`${HOME}/.aws/credentials`]: `[default]\naws_secret_access_key = ${j('wJalrXUtnFEMI', '/K7MDENG/bPxRfiCY', 'zEXAMPLEKEY9')}\n`,
    },
    git: (args): GitAnswer | undefined => (args[0] === 'check-ignore' ? { code: 1 } : undefined),
  })
  await $.session.start({ cwd: ROOT } as never)
  const told = w.said.join('\n')
  expect(told).toContain('自检发现 1 个问题')
  expect(told).toContain('.env 是密钥文件，但没被 git 忽略')
  const out = await $.command.run({ command: 'secretguard', args: 'doctor', origin: 'user', presentation: 'inline' } as never)
  const text = String((out as { text?: string }).text)
  expect(text).toContain('诱饵试扫：7 项全认对')
  expect(text).toContain('.env：')
  expect(text).toContain('有 1 个值不到 6 位')
  expect(text).toContain('~/.aws/credentials')
  expect(text).toContain('人自己敲 git commit / git push 时：也会扫')
  expect(text + told).not.toContain(CASUAL)
})

test('Session start: gitleaks bundled in the plugin is installed to one global location and wired into the project pre-commit and pre-push hooks, with one message; not repeated on the next start; no network access throughout', async ($, on) => {
  const w = world(on, { files: { [`${ROOT}/.git/hooks/pre-commit`]: '#!/bin/sh\nnpx lint-staged\n' } })
  await $.session.start({ cwd: ROOT } as never)
  const told = w.said.join('\n')
  expect(told).toContain('装好了 gitleaks 8.30.1')
  expect(told).toContain('接上了这个项目的提交前、推送前检查')
  expect(told).toContain('"gitHooks": false')
  // Install: uses the Windows package bundled in the plugin and puts it in the single global location under the user directory
  const install = w.ran.find(r => (r.argv[1] ?? '').endsWith('/scripts/install-gitleaks.sh'))
  expect(install?.argv[2]).toMatch(/\/vendor\/gitleaks\/gitleaks_8\.30\.1_windows_x64\.zip$/)
  expect(install?.argv[3]).toMatch(/^[0-9a-f]{64}$/)
  expect(install?.argv[4]).toBe(`${HOME}/.secretguard/bin/gitleaks-8.30.1.exe`)
  // Wire in: the two hook scripts go into .git/hooks, and the original pre-commit is renamed and kept
  expect(w.read(`${ROOT}/.git/hooks/pre-commit`)).toContain('secretguard-managed')
  expect(w.read(`${ROOT}/.git/hooks/pre-push`)).toContain('secretguard-managed')
  expect(w.read(`${ROOT}/.git/hooks/pre-commit.pre-secretguard`)).toContain('lint-staged')
  const runner = String(w.read(`${ROOT}/.git/secretguard/hook.sh`))
  expect(runner).toContain(`GL='${HOME}/.secretguard/bin/gitleaks-8.30.1.exe'`)
  expect(runner).toContain('--redact')
  // The rule file for gitleaks: its own default rules plus the plugin's extra rules, the part gitleaks cannot read is removed, and the allowlisted paths are included
  const conf = String(w.read(`${ROOT}/.git/secretguard/gitleaks.toml`))
  expect(conf).toContain('useDefault = true')
  expect(conf).toContain('id = "env-style-secret"')
  expect(conf).not.toContain('\\1@')
  expect(conf).toContain('testdata')
  // No network, no changes to git settings
  expect(w.ran.some(r => r.argv.some(a => /^https?:|^curl$|^wget$/.test(a)))).toBe(false)
  expect(w.ran.some(r => r.argv[0] === 'git' && r.argv.includes('config') && !r.argv.some(x => x === '--get' || x === '--get-all'))).toBe(false)
  // Start again: already set up, so no repeated message and no reinstall
  const before = w.said.length
  const installs = w.ran.filter(r => (r.argv[1] ?? '').endsWith('/scripts/install-gitleaks.sh')).length
  await $.session.start({ cwd: ROOT } as never)
  expect(w.said.slice(before).join('\n')).not.toContain('接上了')
  expect(w.ran.filter(r => (r.argv[1] ?? '').endsWith('/scripts/install-gitleaks.sh')).length).toBe(installs)
})

test('gitHooks: false in the project config: nothing is installed or wired; hooks wired earlier are removed and the original hook is renamed back', async ($, on) => {
  const w = world(on, { files: { [`${ROOT}/.git/hooks/pre-commit`]: '#!/bin/sh\nnpx lint-staged\n' } })
  await $.session.start({ cwd: ROOT } as never)
  expect(w.read(`${ROOT}/.git/hooks/pre-commit`)).toContain('secretguard-managed')
  w.put(`${ROOT}/.secretguard.json`, JSON.stringify({ gitHooks: false }))
  await $.session.start({ cwd: ROOT } as never)
  expect(w.read(`${ROOT}/.git/hooks/pre-commit`)).toBe('#!/bin/sh\nnpx lint-staged\n')
  expect(w.read(`${ROOT}/.git/hooks/pre-push`)).toBeUndefined()
  expect(w.said.join('\n')).toContain('撤掉了')
  const out = await $.command.run({ command: 'secretguard', args: 'doctor', origin: 'user', presentation: 'inline' } as never)
  expect(String((out as { text?: string }).text)).toContain('不扫（项目 .secretguard.json 里写了 "gitHooks": false）')
})

test('Project config: custom secret files, allowed directories, where to store; a broken config must be reported', async ($, on) => {
  const w = world(on, {
    files: {
      [`${ROOT}/.secretguard.json`]: JSON.stringify({ secretFiles: ['config/prod.env', 'deploy/keys/*.token'], storeFile: 'private/keys.env', allowPaths: ['fixtures/'] }),
      [`${ROOT}/config/prod.env`]: `API_SECRET=${j('s3cr3t', '-Pr0d-9x8y7z')}\n`,
      [`${ROOT}/deploy/keys/ci.token`]: `CI_TOKEN=${j('tok', '-9f8e7d6c5b4a')}\n`,
      [`${ROOT}/deploy/keys/readme.md`]: '这个目录放令牌\n',
    },
  })
  on('prompt.submit', (_, e) => ({ text: e.text }))
  on('tool.run', (_, e) => ({ result: { type: 'text' as const, file: { filePath: String((e as { file_path?: string }).file_path), content: `t=${GH}`, numLines: 1, startLine: 1, totalLines: 1 } } }))
  const read = await $.tool.run({ tool: 'Read', file_path: `${ROOT}/config/prod.env`, tool_use_id: 't1' })
  expect(read.deny).toContain('登记的密钥文件')
  // Registered by wildcard: matching files are refused, non-matching files in the same directory are read as usual
  expect((await $.tool.run({ tool: 'Read', file_path: `${ROOT}/deploy/keys/ci.token`, tool_use_id: 't1b' })).deny).toContain('登记的密钥文件')
  expect((await $.tool.run({ tool: 'Read', file_path: `${ROOT}/deploy/keys/readme.md`, tool_use_id: 't1c' })).deny).toBeUndefined()
  const fixture = await $.tool.run({ tool: 'Read', file_path: `${ROOT}/fixtures/a.txt`, tool_use_id: 't2' })
  expect(JSON.stringify(fixture)).toContain(GH)
  await $.prompt.submit({ wait: false, origin: { kind: 'composer' }, text: `token ${GH}` })
  expect(w.read(`${ROOT}/private/keys.env`)).toContain(GH)

  // Broken config: do not limp along, block and explain why
  w.put(`${ROOT}/.secretguard.json`, '{ 写坏了')
  const out = await $.command.run({ command: 'secretguard', args: 'doctor', origin: 'user', presentation: 'inline' } as never)
  expect(String((out as { text?: string }).text)).toContain('.secretguard.json 不是合法的 JSON')
  const blocked = await $.tool.run({ tool: 'Bash', command: 'ls', tool_use_id: 't3' })
  expect(blocked.deny).toContain('.secretguard.json 不是合法的 JSON')
})

test('Pushing: a place a person has checked and listed in .gitleaksignore is let through and the user is told; what is not listed still blocks', async ($, on) => {
  const IGNORE = `${ROOT}/.gitleaksignore`
  const w = world(on, {
    files: { [IGNORE]: `# checked\n${HASH2}:ci/deploy.yml:github-pat:7\n` },
    git: (args): GitAnswer | undefined => {
      if (args[0] === 'rev-list') return { out: `${HASH1}\n${HASH2}\n` }
      if (args[0] === 'rev-parse') return { out: `${ROOT}\n` }
      if (args[0] === 'show') return { out: `commit:${HASH1}\n\n${patch('src/a.ts', 3, [`const t = "${GH}"`])}commit:${HASH2}\n\n${patch('ci/deploy.yml', 7, [`  token: ${GH}`])}` }
      return undefined
    },
  })
  let ran = 0
  on('tool.run', () => {
    ran += 1
    return bashOk()
  })
  const command = ['git', ['pu', 'sh'].join(''), 'origin', 'main'].join(' ')
  const a = await $.tool.run({ tool: 'Bash', command, tool_use_id: 't1' })
  expect(a.deny).toContain(`${HASH1.slice(0, 12)} src/a.ts:3:github-pat`)
  expect(a.deny).not.toContain('ci/deploy.yml')
  expect(a.deny).toContain('.gitleaksignore')
  expect(ran).toBe(0)
  w.put(IGNORE, `${HASH2}:ci/deploy.yml:github-pat:7\n${HASH1}:src/a.ts:github-pat:3\n`)
  const b = await $.tool.run({ tool: 'Bash', command, tool_use_id: 't2' })
  expect(b.deny).toBeUndefined()
  expect(ran).toBe(1)
  expect(w.said.join('\n')).toContain('2 处是 .gitleaksignore 里登记过的')
  expect(w.said.join('\n') + String(a.deny)).not.toContain(GH)
})
