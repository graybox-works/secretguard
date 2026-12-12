// Test base: poses as the engine. An in-memory fake file system plus scriptable git / command answers, recording every message the plugin sends out.
import type { On } from 'claude-code'

import { gitleaksToml, promptToml, secretguardToml } from './rules.generated'

export const ROOT = 'C:/proj'
export const HOME = 'C:/Users/u'

type File = { text: string; mtimeMs: number; version: number }
export type GitAnswer = { code?: number; out?: string; err?: string }

export type World = {
  files: Map<string, File>
  // What the plugin says out loud: the text of ui.log
  said: string[]
  // Processes the plugin started
  ran: { argv: readonly string[]; cwd?: string; env?: Record<string, string> }[]
  mcp: { server: string; tool: string; args: unknown }[]
  put: (path: string, text: string) => void
  read: (path: string) => string | undefined
  // Everything the plugin wrote itself, other than the file that stores secrets
  written: () => string
}

export type Opts = {
  files?: Record<string, string>
  env?: Record<string, string>
  // Process environment variables (what env / set prints)
  processEnv?: Record<string, string>
  git?: (args: readonly string[], cwd: string | undefined) => GitAnswer | undefined
  shell?: (command: string, env: Record<string, string>) => { exitCode?: number; stdout?: string; stderr?: string }
  mcpResult?: { content: { type: string; text?: string }[]; isError: boolean }
  // Make reading the rule files fail (to test "refuse on error")
  breakRules?: boolean
  cwd?: string
}

const norm = (p: string): string => p.replace(/\\/g, '/').replace(/\/+$/, '')
const key = (p: string): string => norm(p).toLowerCase()

export function world(on: On, opts: Opts = {}): World {
  const files = new Map<string, File>()
  let clock = 1000
  const wrote = new Map<string, string>()
  const put = (path: string, text: string): void => {
    clock += 10
    files.set(key(path), { text, mtimeMs: clock, version: (files.get(key(path))?.version ?? 0) + 1 })
  }
  for (const [p, t] of Object.entries(opts.files ?? {})) put(p, t)
  const w: World = {
    files, said: [], ran: [], mcp: [], put,
    read: p => files.get(key(p))?.text,
    written: () => [...wrote.entries()].filter(([p]) => !p.endsWith('secrets.env')).map(([, t]) => t).join('\n'),
  }
  const ruleFile = (p: string): string | undefined =>
    p.endsWith('/rules/gitleaks.toml') ? gitleaksToml : p.endsWith('/rules/secretguard.toml') ? secretguardToml : p.endsWith('/rules/prompt.toml') ? promptToml : undefined

  on('session.root', () => ({ value: ROOT }))
  on('session.cwd', () => ({ value: opts.cwd ?? ROOT }))
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  on('session.info', () => ({ value: { platform: 'windows' } as never }))
  on('command.register', () => ({ value: { command: 'secretguard' } }))
  on('ui.log', (_, e) => {
    w.said.push(e.text)
    return { value: undefined }
  })
  on('env.get', (_, e) => ({ value: { USERPROFILE: HOME, ...(opts.env ?? {}) }[e.name] }))
  on('state.get', () => ({ value: { value: undefined, version: 0 } }))
  on('fs.read', (_, e) => {
    const p = norm(e.path)
    const rule = ruleFile(p)
    if (rule !== undefined) return opts.breakRules === true ? { deny: 'broken' } : { value: rule }
    const f = files.get(key(p))
    return f === undefined ? { deny: `fs.read failed: ENOENT` } : { value: f.text }
  })
  on('fs.exists', (_, e) => ({ value: files.has(key(e.path)) || [...files.keys()].some(k => k.startsWith(`${key(e.path)}/`)) }))
  on('fs.stat', (_, e) => {
    const f = files.get(key(e.path))
    if (f === undefined) return { deny: 'fs.stat failed: ENOENT' }
    return { value: { kind: 'file' as const, size: f.text.length, mtimeMs: f.mtimeMs, isLink: false, version: f.version, ...(e.resolve ? { realPath: norm(e.path) } : {}) } }
  })
  on('fs.list', (_, e) => {
    const dir = `${key(e.path)}/`
    const out: { name: string; kind: 'file' | 'dir'; size: number; mtimeMs: number; isLink: boolean }[] = []
    for (const [p, f] of files) {
      if (!p.startsWith(dir)) continue
      const rest = p.slice(dir.length)
      if (!rest.includes('/')) out.push({ name: rest, kind: 'file', size: f.text.length, mtimeMs: f.mtimeMs, isLink: false })
    }
    return { value: out }
  })
  on('fs.write', (_, e) => {
    const cur = files.get(key(e.path))
    if (e.ifVersion !== undefined && (cur?.version ?? 0) !== e.ifVersion) return { value: { isSet: false, version: cur?.version ?? 0 } }
    put(e.path, e.text)
    wrote.set(key(e.path), e.text)
    return { value: e.ifVersion === undefined ? undefined : { isSet: true, version: files.get(key(e.path))!.version } }
  })
  on('fs.remove', (_, e) => {
    files.delete(key(e.path))
    return { value: undefined }
  })
  on('fs.rename', (_, e) => {
    const f = files.get(key(e.from))
    if (f === undefined) return { deny: 'fs.rename failed: ENOENT' }
    files.delete(key(e.from))
    put(e.to, f.text)
    return { value: undefined }
  })
  on('process.run', (_, e) => {
    const cwd = e.init?.cwd
    const env = e.init?.env
    w.ran.push({ argv: e.argv, ...(cwd === undefined ? {} : { cwd }), ...(env === undefined ? {} : { env }) })
    const ok = (stdout: string, exitCode = 0, stderr = '') => ({ value: { exitCode, stdout, stderr, isStdoutTruncated: false, isStderrTruncated: false } })
    const a0 = e.argv[0] ?? ''
    if (a0 === 'cmd' || a0 === 'env') return ok(Object.entries(opts.processEnv ?? {}).map(([k, v]) => `${k}=${v}`).join('\n'))
    if (a0 === 'git') {
      const args = e.argv[1] === '-c' ? e.argv.slice(3) : e.argv.slice(1)
      const ans = opts.git?.(args, cwd)
      if (ans !== undefined) return ok(ans.out ?? '', ans.code ?? 0, ans.err ?? '')
      if (args[0] === '--exec-path') return ok('C:/Program Files/Git/mingw64/libexec/git-core\n')
      if (args[0] === 'rev-parse' && args[1] === '--is-inside-work-tree') return ok('true\n')
      if (args[0] === 'rev-parse' && args[1] === '--git-common-dir') return ok('.git\n')
      if (args[0] === 'rev-parse' && args[1] === '--show-toplevel') return ok(`${ROOT}\n`)
      if (args[0] === 'config') return ok('', 1)
      if (args[0] === 'check-ignore') return ok('', 0)
      if (args[0] === 'ls-files' && args[1] === '--error-unmatch') return ok('', 1)
      return ok('')
    }
    // The gitleaks install script: pretend it succeeded and put the program at the last argument
    if ((e.argv[1] ?? '').endsWith('/scripts/install-gitleaks.sh')) {
      put(e.argv[4] ?? '', '(gitleaks 程序)')
      return ok('')
    }
    const r = opts.shell?.(e.argv[e.argv.length - 1] ?? '', env ?? {})
    return ok(r?.stdout ?? '', r?.exitCode ?? 0, r?.stderr ?? '')
  })
  on('mcp.call', (_, e) => {
    w.mcp.push({ server: e.server, tool: e.tool, args: e.args })
    return { value: opts.mcpResult ?? { content: [{ type: 'text', text: 'ok' }], isError: false } }
  })
  return w
}

// Fake secrets are assembled at run time: no complete value appears in the repository
export const j = (...parts: string[]): string => parts.join('')
