#!/usr/bin/env node
// Uses a real git to check scanning before commit / push: builds a repo and a fake remote under .temp/gitreal and calls the plugin's check function directly
// (the engine interface is stood in for by Node files and processes), to see whether it scans what real git prints correctly.
// The plugin tests fake git; this covers the real-git part. Nothing is ever pushed: the fake remote is made by cloning, and the check function itself only reads.
// Usage: node --import <repo>/scripts/ts-resolve.mjs tests-node/git-real.mjs
import { execFileSync, spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { checkShellCommand } from '../src/gitcheck'
import { ready, resetForTest } from '../src/state'

const root = join(dirname(fileURLToPath(import.meta.url)), '..').replace(/\\/g, '/')
const base = `${root}/.temp/gitreal`
const repo = `${base}/repo`
const remote = `${base}/remote.git`
const home = `${base}/home`
const AL = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
const rnd = n => [...randomBytes(n)].map(b => AL[b % AL.length]).join('')
// Fake secrets are generated at runtime and never stored in the repo
const TOKEN = `ghp_${rnd(36)}`
const TOKEN2 = `glpat-${rnd(20)}`
const CASUAL = `Kq7!${rnd(8)}`

rmSync(base, { recursive: true, force: true })
mkdirSync(repo, { recursive: true })
mkdirSync(home, { recursive: true })
const git = (...a) => execFileSync('git', a, { cwd: repo, stdio: ['ignore', 'pipe', 'pipe'] }).toString().trim()
const put = (rel, text) => {
  mkdirSync(dirname(`${repo}/${rel}`), { recursive: true })
  writeFileSync(`${repo}/${rel}`, text)
}

const CAP = 4 * 1024 * 1024
const $ = {
  plugin: { root },
  session: { root: async () => repo, cwd: async () => repo },
  env: { get: async name => (name === 'USERPROFILE' || name === 'HOME' ? home : undefined) },
  ui: { log: () => {} },
  fs: {
    read: async p => readFileSync(p, 'utf8'),
    exists: async p => existsSync(p),
    stat: async (p, o) => {
      const s = statSync(p)
      return { kind: s.isDirectory() ? 'dir' : 'file', size: s.size, mtimeMs: s.mtimeMs, isLink: false, version: Math.floor(s.mtimeMs), ...(o?.resolve ? { realPath: p } : {}) }
    },
    list: async p => readdirSync(p, { withFileTypes: true }).map(e => {
      const s = statSync(join(p, e.name))
      return { name: e.name, kind: e.isDirectory() ? 'dir' : 'file', size: s.size, mtimeMs: s.mtimeMs, isLink: false }
    }),
    write: async (p, text) => {
      mkdirSync(dirname(p), { recursive: true })
      writeFileSync(p, text)
      return { isSet: true, version: 1 }
    },
  },
  process: {
    // Same as the engine: output is capped at 4 MiB; beyond that it is truncated and flagged
    run: async (argv, init = {}) => {
      const r = spawnSync(argv[0], argv.slice(1), { cwd: init.cwd, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 })
      if (r.error) throw r.error
      const out = r.stdout ?? ''
      return { exitCode: r.status ?? 1, stdout: out.slice(0, CAP), stderr: (r.stderr ?? '').slice(0, CAP), isStdoutTruncated: out.length > CAP, isStderrTruncated: false }
    },
  },
}

let failed = 0
const hide = s => String(s).split(TOKEN).join('«decoy»').split(TOKEN2).join('«decoy»').split(CASUAL).join('«decoy»')
async function expectDeny(name, command, ...needles) {
  resetForTest()
  const st = await ready($)
  const said = await checkShellCommand($, st, command)
  const leaked = said !== undefined && [TOKEN, TOKEN2, CASUAL].some(v => said.includes(v))
  const ok = said !== undefined && needles.every(n => said.includes(n)) && !leaked
  if (!ok) failed += 1
  console.log(`${ok ? 'pass' : 'FAIL'}  ${name}${ok ? '' : `\n      got: ${said === undefined ? '(let through)' : hide(said).slice(0, 300)}${leaked ? '\n      the refusal message leaked a value!' : ''}`}`)
}
async function expectAllow(name, command) {
  resetForTest()
  const st = await ready($)
  const said = await checkShellCommand($, st, command)
  if (said !== undefined) failed += 1
  console.log(`${said === undefined ? 'pass' : 'FAIL'}  ${name}${said === undefined ? '' : `\n      got: ${hide(said).slice(0, 300)}`}`)
}

// ---- Build the repo: one clean initial commit; the fake remote is a clone of it ----
git('init', '-q', '-b', 'main')
git('config', 'user.name', 'tester')
git('config', 'user.email', 'tester@example.org')
git('config', 'core.autocrlf', 'false')
put('README.md', '# temp repo\n')
put('.gitignore', '.env\n.secretguard/\n')
put('.env', `DB_PASSWORD=${CASUAL}\n`)
git('add', '-A')
git('commit', '-q', '-m', 'initial')
execFileSync('git', ['clone', '-q', '--bare', repo, remote])
git('remote', 'add', 'origin', remote)
git('fetch', '-q', 'origin')

console.log(`git version: ${execFileSync('git', ['--version']).toString().trim()}\n`)

// ---- Commit ----
await expectAllow('staged changes empty: let through', 'git commit -m x')
put('src/ok.ts', 'export const answer = 42\n')
git('add', 'src/ok.ts')
await expectAllow('staged content has no secret: let through', 'git commit -m "add a file"')
put('config/app.yml', `name: demo\nregion: ap\ngithub_token: ${TOKEN}\n`)
git('add', 'config/app.yml')
await expectDeny('staged changes contain a secret: refuse, report file:line:type', 'git commit -m "add config"', 'config/app.yml:3:github-pat')
// UTF-16 text (what the Windows shell's > redirect writes) is binary to git: the patch says nothing about its content, so it is fetched again as text
const wide = text => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, 'utf16le')])
writeFileSync(join(repo, 'wide.txt'), wide(`name: demo\r\ngithub_token: ${TOKEN}\r\n`))
writeFileSync(join(repo, 'logo.bin'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 0, 0, 13, 1, 2, 3, 0, 0, 255, 254, 0]))
git('add', 'wide.txt', 'logo.bin')
await expectDeny('staged UTF-16 file contains a secret: refuse, report file:line:type', 'git commit -m "add config"', 'wide.txt:2:github-pat')
git('reset', '-q', 'HEAD', '--', 'wide.txt', 'logo.bin')
rmSync(join(repo, 'wide.txt'))
rmSync(join(repo, 'logo.bin'))
await expectDeny('commit from a subdirectory with git -C: refused the same way', `git -C ${repo}/src commit -m x`, 'config/app.yml:3:github-pat')
git('reset', '-q', 'HEAD', '--', 'config/app.yml')
rmSync(`${repo}/config`, { recursive: true })
git('commit', '-q', '-m', 'add a file')
put('src/ok.ts', `export const answer = 42\n// temporary debugging\nconst pw = "${CASUAL}"\n`)
await expectAllow('change not staged and no -a: this commit does not include it, let through', 'git commit -m x --allow-empty')
await expectDeny('git commit -a: unstaged changes also go into the commit, refuse (a registered casual password the rules cannot recognize, matched by its value)', 'git commit -am "debug"', 'src/ok.ts:3:登记值 DB_PASSWORD')
await expectDeny('git commit with a path: refused the same way', 'git commit -m x -- src/ok.ts', 'src/ok.ts:3:')
git('checkout', '-q', '--', 'src/ok.ts')
put('文档/部署 说明.md', `# Deploy\n\nToken:\n\n${TOKEN2}\n`)
await expectAllow('new file with a secret not yet git added: this commit does not include it, let through', 'git commit -m x --allow-empty')
await expectDeny('git add . && git commit chained: the new file goes into the commit, refuse (Chinese file name with a space)', 'git add . && git commit -m "add doc"', '文档/部署 说明.md:5:gitlab-pat')
await expectDeny('git add -A; git commit hidden inside bash -c: refused the same way', 'bash -c "git add -A; git commit -m x"', '文档/部署 说明.md:5:gitlab-pat')
rmSync(`${repo}/文档`, { recursive: true })

// ---- Push ----
await expectAllow('local has one more clean commit than the remote: let through', 'git push origin main')
put('ci/deploy.yml', `deploy:\n  image: app\n  token: ${TOKEN}\n`)
git('add', '-A')
git('commit', '-q', '-m', 'add CI')
const leakCommit = git('rev-parse', 'HEAD').slice(0, 12)
put('ci/deploy.yml', 'deploy:\n  image: app\n  token: ${CI_TOKEN}\n')
git('add', '-A')
git('commit', '-q', '-m', 'read the token from the environment')
await expectDeny('secret is in history and the latest commit removed it: still refuse, reporting that commit', 'git push origin main', `${leakCommit} ci/deploy.yml:3:github-pat`, '作废')
await expectDeny('git push with no arguments: same', 'git push', `${leakCommit} ci/deploy.yml:3:github-pat`)
await expectDeny('git push --all: same', 'git push --all origin', 'ci/deploy.yml:3:github-pat')
await expectDeny('gh pr create (pushes the branch as a side effect): same', 'gh pr create --fill', 'ci/deploy.yml:3:github-pat')
await expectAllow('git push --dry-run: no real push, let through', 'git push --dry-run origin main')
// A place a person has checked and listed in .gitleaksignore (full commit id:file:rule:line) is let through; take the list away and it blocks again
const PUSH = ['git', ['pu', 'sh'].join(''), 'origin', 'main'].join(' ')
put('.gitleaksignore', `${git('rev-parse', leakCommit)}:ci/deploy.yml:github-pat:3\n`)
await expectAllow('the place is listed in .gitleaksignore: let through', PUSH)
put('.gitleaksignore', `${git('rev-parse', leakCommit)}:ci/deploy.yml:github-pat:2\n`)
await expectDeny('listed with another line number: still refused', PUSH, `${leakCommit} ci/deploy.yml:3:github-pat`)
rmSync(`${repo}/.gitleaksignore`)
await expectDeny('list removed: refused again', PUSH, `${leakCommit} ci/deploy.yml:3:github-pat`)
// Once the fake remote already has these commits (re-clone as the remote, fetch again), there is nothing new to scan
rmSync(remote, { recursive: true, force: true })
execFileSync('git', ['clone', '-q', '--bare', repo, remote])
git('fetch', '-q', 'origin')
await expectAllow('remote already has all commits: nothing to push, let through', 'git push origin main')
// New branch: scan only the commits on this branch that the remote lacks; merged-in commits count too
git('checkout', '-q', '-b', 'feature')
put('feature.txt', 'hello\n')
git('add', '-A')
git('commit', '-q', '-m', 'feature')
await expectAllow('new branch has clean commits: let through', 'git push -u origin feature')
git('checkout', '-q', '-b', 'side', 'main')
put('side/secret.txt', `api_token = "${TOKEN2}"\n`)
git('add', '-A')
git('commit', '-q', '-m', 'side branch')
const sideCommit = git('rev-parse', 'HEAD').slice(0, 12)
git('checkout', '-q', 'feature')
git('merge', '-q', '--no-ff', '-m', 'merge side branch', 'side')
await expectDeny('secret was merged in from another branch: refuse, reporting the commit that brought it in', 'git push -u origin feature', `${sideCommit} side/secret.txt:1:`)
await expectDeny('git push origin HEAD:refs/heads/x form: same', 'git push origin HEAD:refs/heads/x', 'side/secret.txt:1:')
await expectAllow('push only the clean main: let through (not affected by secrets on other branches)', 'git push origin main')
// A commit larger than 4 MiB: if it cannot be read in batches, read commit by commit and file by file
git('checkout', '-q', '-b', 'big', 'main')
put('big/data.txt', `${'0123456789abcdef'.repeat(64)}\n`.repeat(5200))
put('big/small.yml', `key:\n  github_token: ${TOKEN}\n`)
git('add', '-A')
git('commit', '-q', '-m', 'big file')
await expectDeny('big commit (a small file with a secret next to a 5 MiB file): the secret in the small file is still found', 'git push origin big', 'big/small.yml:2:github-pat')
git('checkout', '-q', '-b', 'big2', 'main')
put('big/data.txt', `${'0123456789abcdef'.repeat(64)}\n`.repeat(5200))
git('add', '-A')
git('commit', '-q', '-m', 'big file only')
await expectDeny('a single file change over 4 MiB cannot be fully scanned: do not let through, say what to do', 'git push origin big2', '扫不完', 'allowPaths')
writeFileSync(`${repo}/.secretguard.json`, JSON.stringify({ allowPaths: ['big/'] }))
await expectAllow('after adding the directory to the allowlist: let through', 'git push origin big2')
rmSync(`${repo}/.secretguard.json`)

// ---- Outside a git repo ----
const outside = `${base}/plain`
mkdirSync(outside, { recursive: true })
await expectAllow('git commit outside a git repo: nothing to scan, let through (git reports the error itself)', `git -C ${outside} commit -m x`)

console.log(`\nReal git check finished: ${failed} FAIL`)
rmSync(base, { recursive: true, force: true })
process.exit(failed > 0 ? 1 : 0)
