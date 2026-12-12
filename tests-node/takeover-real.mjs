#!/usr/bin/env node
// Uses a real git and a real gitleaks to check the plugin taking over a project's pre-commit and pre-push hooks: builds several repos under .temp/takeover and calls the plugin's takeover function
// (the engine interface is stood in for by Node files and processes), then types git commit like a person to see whether it blocks, whether the project's own hooks still run, and whether removal is clean.
// Git's global config is replaced by a temporary one (GIT_CONFIG_GLOBAL), so this machine's real global config is neither touched nor an influence.
// Nothing is ever pushed: the pre-push hook is run directly with the lines git would feed it. No network: gitleaks is unpacked from the package bundled in the plugin.
// Usage: node --import <repo>/scripts/ts-resolve.mjs tests-node/takeover-real.mjs
import { execFileSync, spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { ready, resetForTest } from '../src/state'
import { GITLEAKS_VERSION, gitleaksPath, takeover, takeoverStatus } from '../src/takeover'

const root = join(dirname(fileURLToPath(import.meta.url)), '..').replace(/\\/g, '/')
const base = `${root}/.temp/takeover`
const home = `${base}/home`
const sgHome = `${base}/sg-home` // gitleaks is installed here (freshly each run, which also checks installation)
const SH = process.env.CLAUDE_CODE_GIT_BASH_PATH
  ?? (process.platform === 'win32' ? ['C:/Program Files/Git/bin/bash.exe', 'C:/Program Files (x86)/Git/bin/bash.exe'].find(p => existsSync(p)) : undefined)
  ?? 'sh'
const AL = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
const rnd = n => [...randomBytes(n)].map(b => AL[b % AL.length]).join('')
// Fake secrets are generated at runtime and never stored in the repo
const TOKEN = `ghp_${rnd(36)}`

rmSync(base, { recursive: true, force: true })
mkdirSync(home, { recursive: true })
writeFileSync(`${base}/gitconfig`, '[user]\n\tname = t\n\temail = t@example.org\n[init]\n\tdefaultBranch = main\n[core]\n\tautocrlf = false\n')
process.env.GIT_CONFIG_GLOBAL = `${base}/gitconfig`
process.env.GIT_CONFIG_NOSYSTEM = '1'
// The temp dir is inside the secretguard repo: stop git from looking above it and finding secretguard's own repo
process.env.GIT_CEILING_DIRECTORIES = base
// Behave like a person typing in a terminal: no Claude Code environment marker
delete process.env.CLAUDECODE

let repo = ''
const run = (cmd, args, input) => spawnSync(cmd, args, { cwd: repo, encoding: 'utf8', input })
const git = (...a) => execFileSync('git', a, { cwd: repo, stdio: ['ignore', 'pipe', 'pipe'] }).toString().trim()
const put = (rel, text) => {
  mkdirSync(dirname(`${repo}/${rel}`), { recursive: true })
  writeFileSync(`${repo}/${rel}`, text)
}
const has = rel => existsSync(`${repo}/${rel}`)
const text = rel => (has(rel) ? readFileSync(`${repo}/${rel}`, 'utf8') : '')
const newRepo = name => {
  repo = `${base}/${name}`
  mkdirSync(repo, { recursive: true })
  git('init', '-q', '.')
  put('README.md', '# demo\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'initial')
}

const $ = {
  plugin: { root },
  session: { root: async () => repo, cwd: async () => repo, info: async () => ({ platform: process.platform === 'win32' ? 'windows' : process.platform === 'darwin' ? 'macos' : 'linux' }) },
  env: {
    get: async name => (name === 'USERPROFILE' || name === 'HOME' ? home : name === 'SECRETGUARD_HOME' ? sgHome : name.startsWith('PROCESSOR_') ? process.env[name] : undefined),
  },
  ui: { log: () => {} },
  fs: {
    read: async p => readFileSync(p, 'utf8'),
    exists: async p => existsSync(p),
    stat: async p => {
      const s = statSync(p)
      return { kind: s.isDirectory() ? 'dir' : 'file', size: s.size, mtimeMs: s.mtimeMs, isLink: false, version: Math.floor(s.mtimeMs) }
    },
    list: async p => readdirSync(p, { withFileTypes: true }).map(e => {
      const s = statSync(join(p, e.name))
      return { name: e.name, kind: e.isDirectory() ? 'dir' : 'file', size: s.size, mtimeMs: s.mtimeMs, isLink: false }
    }),
    write: async (p, t) => {
      mkdirSync(dirname(p), { recursive: true })
      writeFileSync(p, t)
      return { isSet: true, version: 1 }
    },
    remove: async p => rmSync(p, { force: true }),
    rename: async (a, b) => renameSync(a, b),
  },
  process: {
    run: async (argv, init = {}) => {
      // For git processes started by Claude Code, the hooks directory is overridden to the null device by environment variables (measured in a real session): do the same here, but not for the ones a person types
      const env = argv[0] === 'git' ? { ...process.env, GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'core.hooksPath', GIT_CONFIG_VALUE_0: '/dev/null' } : process.env
      const r = spawnSync(argv[0], argv.slice(1), { cwd: init.cwd, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, env })
      if (r.error) throw r.error
      return { exitCode: r.status ?? 1, stdout: r.stdout ?? '', stderr: r.stderr ?? '', isStdoutTruncated: false, isStderrTruncated: false }
    },
  },
}

let failed = 0
let count = 0
const hide = s => String(s).split(TOKEN).join('«decoy»')
const check = (name, ok, detail = '') => {
  count += 1
  if (!ok) failed += 1
  console.log(`${ok ? 'pass' : 'FAIL'}  ${name}${ok || detail === '' ? '' : `\n      ${hide(detail).replace(/\s+/g, ' ').slice(0, 400)}`}`)
}
async function take(cfgText) {
  if (cfgText === undefined) rmSync(`${repo}/.secretguard.json`, { force: true })
  else put('.secretguard.json', cfgText)
  resetForTest()
  const st = await ready($)
  return { st, r: await takeover($, st, SH, st.cfg) }
}
// Commit like a person: a commit with a secret should be blocked, a clean one should pass
const commitSecret = file => {
  put(file, `token: ${TOKEN}\n`)
  git('add', '-A')
  const r = run('git', ['commit', '-m', 'with secret'])
  return { blocked: r.status !== 0, out: `${r.stdout}${r.stderr}` }
}
const unstage = file => {
  git('reset', '-q', 'HEAD', '--', file)
  rmSync(`${repo}/${file}`, { force: true })
}
const commitClean = file => {
  put(file, `note ${rnd(6)}\n`)
  git('add', '-A')
  const r = run('git', ['commit', '-m', 'clean'])
  return { ok: r.status === 0, out: `${r.stdout}${r.stderr}` }
}
const marker = (rel, name) => `#!/bin/sh\necho ran >> "$(git rev-parse --show-toplevel)/.ran-${name}"\n`

// ---- 1. A project with nothing in it: install the program and hook straight in ----
newRepo('plain')
let { st, r } = await take()
check('gitleaks installed and hooked in (state ok)', r.state === 'ok' && r.problems.length === 0, JSON.stringify(r))
check('gitleaks program installed in the one global location and runs', existsSync(await gitleaksPath($, st)) && run(await gitleaksPath($, st), ['version']).stdout.trim() === GITLEAKS_VERSION)
check('no install package or temp directory left after installing', readdirSync(dirname(await gitleaksPath($, st))).every(n => n.startsWith('gitleaks-')), readdirSync(dirname(await gitleaksPath($, st))).join(' '))
check('the message says it was hooked in', r.did.some(d => d.includes('接上了')))
check('pre-commit and pre-push both placed', text('.git/hooks/pre-commit').includes('secretguard-managed') && text('.git/hooks/pre-push').includes('secretguard-managed'))
let c = commitSecret('config/app.yml')
check('person types git commit with a secret: blocked', c.blocked, c.out)
check('reports file:line:type', c.out.includes('config/app.yml:1:github-pat'), c.out)
check('output contains no secret value', !c.out.includes(TOKEN) && !c.out.includes(TOKEN.slice(4, 20)))
unstage('config/app.yml')
check('clean commit passes as usual', commitClean('notes.txt').ok)
let again = await take()
check('running again changes nothing (no repeated message)', again.r.state === 'ok' && again.r.did.length === 0, JSON.stringify(again.r.did))
let status = await takeoverStatus($, again.st, true)
check('self-check says hooked in', status.problems.length === 0 && status.lines.some(l => l.includes('也会扫')), JSON.stringify(status))

// UTF-16 text (what the Windows shell's > redirect writes) is binary to git: it has to be converted and scanned as well
const wide = text => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, 'utf16le')])
writeFileSync(`${repo}/wide.txt`, wide(`token: ${TOKEN}\r\n`))
git('add', '-A')
const w = run('git', ['commit', '-m', 'utf-16 with secret'])
check('UTF-16 file with a secret: commit blocked', w.status !== 0, `${w.stdout}${w.stderr}`)
check('UTF-16 file: reports file:line:type and no value', `${w.stdout}${w.stderr}`.includes('wide.txt:1:github-pat') && !`${w.stdout}${w.stderr}`.includes(TOKEN), `${w.stdout}${w.stderr}`)
unstage('wide.txt')
writeFileSync(`${repo}/wide-ok.txt`, wide('just a note\r\n'))
git('add', '-A')
check('UTF-16 file without a secret: commit passes', run('git', ['commit', '-m', 'utf-16 clean']).status === 0)
check('UTF-16 scan leaves no temporary directory behind', !readdirSync(`${repo}/.git/secretguard`).some(n => n.startsWith('wide.')))

// Pre-push: block a secret that was in history (even if a later commit removed it). The script is run with the line git would feed it, no real push
put('ci.yml', `deploy: ${TOKEN}\n`)
writeFileSync(`${repo}/wide-ci.txt`, wide(`deploy: ${TOKEN}\r\n`))
git('add', '-A')
run('git', ['commit', '--no-verify', '-q', '-m', 'person skipped the hook and committed a secret'])
put('ci.yml', 'deploy: ${CI_TOKEN}\n')
git('add', '-A')
run('git', ['commit', '-q', '-m', 'read from environment variable'])
const head = git('rev-parse', 'HEAD')
const ZERO = '0'.repeat(40)
let p = run(SH, ['.git/hooks/pre-push', 'origin', 'file:///nowhere'], `refs/heads/main ${head} refs/heads/main ${ZERO}\n`)
check('pre-push: secret in history, blocked', p.status === 1, `${p.stdout}${p.stderr}`)
check('pre-push: reports commit id and file:line:type', /[0-9a-f]{12} ci\.yml:1:github-pat/.test(p.stderr), p.stderr)
check('pre-push: UTF-16 file with a secret in a commit is reported too', /[0-9a-f]{12} wide-ci\.txt:1:github-pat/.test(p.stderr), p.stderr)
check('pre-push: output contains no secret value', !`${p.stdout}${p.stderr}`.includes(TOKEN))
const clean = git('rev-parse', 'HEAD~2')
p = run(SH, ['.git/hooks/pre-push', 'origin', 'file:///nowhere'], `refs/heads/main ${clean} refs/heads/main ${ZERO}\n`)
check('pre-push: commits to push are clean, let through', p.status === 0, `${p.stdout}${p.stderr}`)
p = run(SH, ['.git/hooks/pre-push', 'origin', 'file:///nowhere'], `refs/heads/main ${head} refs/heads/main ${git('rev-parse', 'HEAD~1')}\n`)
check('pre-push: remote already has the commit with the secret, scan only new ones, let through', p.status === 0, `${p.stdout}${p.stderr}`)
p = run(SH, ['.git/hooks/pre-push', 'origin', 'file:///nowhere'], `(delete) ${ZERO} refs/heads/old ${head}\n`)
check('pre-push: deleting a remote branch, let through', p.status === 0, `${p.stdout}${p.stderr}`)

// A place a person has checked and listed in .gitleaksignore (gitleaks' own format) is no longer reported; what is not listed still blocks
const PRE = ['.git', 'hooks', ['pre', ['pu', 'sh'].join('')].join('-')].join('/')
writeFileSync(`${repo}/.gitleaksignore`, `${git('rev-parse', `${head}~1`)}:ci.yml:github-pat:1\n`)
p = run(SH, [PRE, 'origin', 'file:///nowhere'], `refs/heads/main ${head} refs/heads/main ${ZERO}\n`)
check('a place listed in .gitleaksignore is no longer reported', !/[0-9a-f]{12} ci\.yml:1:github-pat/.test(p.stderr), p.stderr)
check('what is not listed still blocks', p.status === 1 && /[0-9a-f]{12} wide-ci\.txt:1:github-pat/.test(p.stderr), p.stderr)
rmSync(`${repo}/.gitleaksignore`)

// Allowed paths
await take('{ "allowPaths": ["legacy/"] }')
c = commitSecret('legacy/old.yml')
check('path in the project allowPaths: not blocked', !c.blocked, c.out)
c = commitSecret('fixtures/sample.yml')
check('test data directory (allowed by default): not blocked', !c.blocked, c.out)

// gitleaks program missing: do not let through, and say why
const bin = await gitleaksPath($, st)
renameSync(bin, `${bin}.away`)
const noBin = commitClean('x.txt')
renameSync(`${bin}.away`, bin)
check('gitleaks program missing: commit not let through, and the reason given', !noBin.ok && noBin.out.includes('找不到 gitleaks 程序'), noBin.out)
git('reset', '-q', 'HEAD', '--', 'x.txt')

// ---- 2. The project already has its own pre-commit ----
newRepo('own-hook')
put('.git/hooks/pre-commit', marker('', 'own'))
if (process.platform !== 'win32') execFileSync('chmod', ['+x', `${repo}/.git/hooks/pre-commit`])
;({ st, r } = await take())
check('original pre-commit renamed and kept', has('.git/hooks/pre-commit.pre-secretguard') && text('.git/hooks/pre-commit').includes('secretguard-managed'))
c = commitSecret('a.yml')
check('with secret: blocked, original hook not called', c.blocked && !has('.ran-own'), c.out)
unstage('a.yml')
check('clean commit: passes, original hook ran afterwards', commitClean('b.txt').ok && has('.ran-own'))
r = (await take('{ "gitHooks": false }')).r
check('turned off in project config: removed, original pre-commit renamed back', r.state === 'off' && !text('.git/hooks/pre-commit').includes('secretguard-managed') && text('.git/hooks/pre-commit').includes('.ran-own') && !has('.git/hooks/pre-commit.pre-secretguard') && !has('.git/hooks/pre-push'), JSON.stringify(r))
c = commitSecret('a.yml')
check('after turning off: no scanning', !c.blocked, c.out)

// ---- 3. The hooks directory is moved elsewhere by global config, and the scripts there chain back to .git/hooks ----
const globalHooks = `${base}/global-hooks`
mkdirSync(globalHooks, { recursive: true })
writeFileSync(`${globalHooks}/_chain.sh`, 'chain_local() {\n  _name=$1; shift\n  _dir=$(git rev-parse --git-common-dir 2>/dev/null) || return 0\n  _hook="$_dir/hooks/$_name"\n  [ -f "$_hook" ] && [ -x "$_hook" ] || return 0\n  "$_hook" "$@"\n}\n')
for (const n of ['pre-commit', 'pre-push']) writeFileSync(`${globalHooks}/${n}`, `#!/bin/sh\n. "$(dirname "$0")/_chain.sh"\necho ran >> "$(git rev-parse --show-toplevel)/.ran-global"\nchain_local ${n} "$@"\n`)
if (process.platform !== 'win32') execFileSync('chmod', ['+x', `${globalHooks}/pre-commit`, `${globalHooks}/pre-push`])
writeFileSync(`${base}/gitconfig`, `${readFileSync(`${base}/gitconfig`, 'utf8')}[core]\n\thooksPath = ${globalHooks}\n`)
newRepo('global-chain')
;({ st, r } = await take())
check('global directory chains back: still placed in .git/hooks, this repo\'s hooks directory setting unchanged', r.state === 'ok' && r.how.includes('串过来') && text('.git/hooks/pre-commit').includes('secretguard-managed') && run('git', ['config', '--local', '--get', 'core.hooksPath']).stdout.trim() === '', JSON.stringify(r))
c = commitSecret('a.yml')
check('with secret: blocked (via the chained global hook)', c.blocked && c.out.includes('a.yml:1:github-pat'), c.out)
unstage('a.yml')
check('clean commit: passes, the global hook also ran', commitClean('b.txt').ok && has('.ran-global'))
status = await takeoverStatus($, st, true)
check('self-check says hooked in', status.problems.length === 0, JSON.stringify(status))
writeFileSync(`${base}/gitconfig`, readFileSync(`${base}/gitconfig`, 'utf8').replace(/\[core\]\n\thooksPath = .*\n/, ''))

// ---- 4. The project points the hooks directory at its own directory (like husky), not chained back ----
newRepo('husky-like')
for (const n of ['pre-commit', 'commit-msg']) put(`.husky/_/${n}`, marker('', `husky-${n}`))
put('.husky/_/husky.sh', '# not a hook script\n')
if (process.platform !== 'win32') execFileSync('chmod', ['+x', `${repo}/.husky/_/pre-commit`, `${repo}/.husky/_/commit-msg`])
git('config', '--local', 'core.hooksPath', '.husky/_')
git('add', '-A')
run('git', ['commit', '--no-verify', '-q', '-m', 'add husky'])
rmSync(`${repo}/.ran-husky-pre-commit`, { force: true })
rmSync(`${repo}/.ran-husky-commit-msg`, { force: true })
;({ st, r } = await take())
check('one layer added: this repo\'s hooks directory points to .git/secretguard/hooks', r.state === 'ok' && git('config', '--local', '--get', 'core.hooksPath').replace(/\\/g, '/').endsWith('.git/secretguard/hooks'), JSON.stringify(r))
c = commitSecret('a.yml')
check('with secret: blocked, the project\'s original pre-commit not called', c.blocked && !has('.ran-husky-pre-commit'), c.out)
unstage('a.yml')
check('clean commit: passes, the project\'s original pre-commit and commit-msg both ran', commitClean('b.txt').ok && has('.ran-husky-pre-commit') && has('.ran-husky-commit-msg'))
again = await take()
check('running again changes nothing', again.r.state === 'ok' && again.r.did.length === 0, JSON.stringify(again.r.did))
r = (await take('{ "gitHooks": false }')).r
check('turned off in project config: this repo\'s hooks directory goes back to .husky/_', r.state === 'off' && git('config', '--local', '--get', 'core.hooksPath') === '.husky/_', JSON.stringify(r))
// Another tool changed the hooks directory back (husky does this on npm install): hook in again next session
r = (await take()).r
git('config', '--local', 'core.hooksPath', '.husky/_')
r = (await take()).r
check('hooks directory changed back by another tool: running again hooks in again', r.state === 'ok' && r.did.some(d => d.includes('接上了')) && git('config', '--local', '--get', 'core.hooksPath').replace(/\\/g, '/').endsWith('.git/secretguard/hooks'), JSON.stringify(r))

// ---- 5. Not a git repo ----
repo = `${base}/not-a-repo`
mkdirSync(repo, { recursive: true })
r = (await take()).r
check('not a git repo: does nothing', r.state === 'not-git' && r.did.length === 0 && !existsSync(`${repo}/.git`), JSON.stringify(r))

// ---- 6. Install script: do not install if the package checksum does not match ----
const fake = `${base}/fake.zip`
writeFileSync(fake, 'not a real package')
const bad = spawnSync(SH, [`${root}/scripts/install-gitleaks.sh`, fake, '0'.repeat(64), `${base}/bad-bin/gitleaks.exe`], { encoding: 'utf8' })
check('package checksum mismatch: not installed, reason given, no half-installed program left', bad.status === 14 && bad.stderr.includes('校验值对不上') && !existsSync(`${base}/bad-bin/gitleaks.exe`) && readdirSync(`${base}/bad-bin`).length === 0, `${bad.status} ${bad.stderr}`)

rmSync(base, { recursive: true, force: true })
console.log(`\nTakeover check finished (${git2()}, gitleaks ${GITLEAKS_VERSION}): ${count} checks, ${failed} FAIL`)
process.exit(failed === 0 ? 0 : 1)

function git2() {
  return execFileSync('git', ['--version']).toString().trim()
}
