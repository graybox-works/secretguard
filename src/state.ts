// "Get ready": read rules, read project config, read the original values of the secrets files everywhere into memory. Everything that touches files and processes goes through $.
// Values exist only in memory (Registry, entries); anything said outward (errors, logs, doctor) carries only names, paths and counts.
import type { EngineInterface } from 'claude-code'

import type { Engine } from './detect'
import { baseOf, dirOf, pathKey, relTo, resolvePath, showPath, slash, tailOf } from './paths'
import {
  Registry, appendDotenv, hasPrivateKey, isSecretName, parseAwsCredentials, parseDotenv, privateKeyLines, urlPassword, ambientLeftover, dropDotenv, envWorthGuarding, worthGuarding,
} from './registry'
import type { EnvEntry } from './registry'
import { loadRules, scanRules } from './rules'
import type { RuleSet } from './rules'
import { globToRegExp, hasGlob } from './shell'

export type E$ = EngineInterface

type FileKind = 'dotenv' | 'aws' | 'pem' | 'scan'

export type SecretFile = {
  abs: string
  key: string
  kind: FileKind
  // Must not be read directly (the whole file is a credential); for false, only the values inside are registered and reading is still allowed (config such as .npmrc)
  deny: boolean
  why: string
  stamp: string
  values: { value: string; label: string }[]
  entries: EnvEntry[]
  // How many values were too short and not registered (doctor reports this)
  short: number
}

export type Config = {
  secretFiles: string[]
  storeFile: string
  allowPaths: string[]
  rules: string[]
  // Whether to take over this project's pre-commit and pre-push hooks (default: take over)
  gitHooks: boolean
}

export type State = {
  engine: Engine
  root: string
  home: string
  win: boolean
  storeAbs: string
  files: SecretFile[]
  // Names usable as placeholders -> values
  entries: Map<string, string>
  allow: (path: string) => boolean
  cfg: Config
  problems: string[]
  saltSaved: boolean
  checkedAt: number
  loadMs: number
}

const DEFAULT_ALLOW = [
  /(^|\/)(testdata|test-data|test_data|fixtures?|__fixtures__|__snapshots__|__mocks__|mocks?|samples?|examples?)(\/|$)/i,
  /\.(example|sample|template|dist|tmpl)(\.[a-z0-9]+)?$/i,
  /(^|\/)\.env\.(example|sample|template|defaults?)$/i,
]
const ENV_FILE = /^\.env(\..+)?$/
const NOT_SECRET_ENV = /(example|sample|template|dist|defaults?|tmpl)$/i
const NOT_KEY_FILE = /^(known_hosts.*|config|authorized_keys.*|.*\.pub|environment|rc)$/i

// A failure reason that can be told to a person directly (the wording is hard-coded here and carries no file content)
export class GuardError extends Error {}

let rulesLoading: Promise<{ rules: RuleSet; promptRules: RuleSet; ms: number }> | undefined
let state: State | undefined
let chain: Promise<unknown> = Promise.resolve()
let envValues: { value: string; label: string }[] | undefined

async function readText($: E$, path: string): Promise<string | undefined> {
  try {
    return await $.fs.read(path)
  } catch {
    return undefined
  }
}

async function stampOf($: E$, path: string): Promise<string | undefined> {
  try {
    const s = await $.fs.stat(path)
    return s.kind === 'file' ? `${s.mtimeMs}:${s.size}` : undefined
  } catch {
    return undefined
  }
}

async function loadRuleFiles($: E$): Promise<{ rules: RuleSet; promptRules: RuleSet; ms: number }> {
  const t0 = performance.now()
  const dir = `${slash($.plugin.root)}/rules`
  let rules = loadRules(await $.fs.read(`${dir}/gitleaks.toml`))
  rules = loadRules(await $.fs.read(`${dir}/secretguard.toml`), rules)
  const promptRules = loadRules(await $.fs.read(`${dir}/prompt.toml`))
  return { rules, promptRules, ms: performance.now() - t0 }
}

const randomSalt = (): string => {
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  return [...bytes].map(b => b.toString(16).padStart(2, '0')).join('')
}

const allowExtra = (globs: string[]): RegExp[] =>
  globs.map(g => {
    const s = slash(g)
    // Ending with / means a directory; without / it matches at any level
    if (s.endsWith('/')) return new RegExp(`(^|/)${globToRegExp(s.slice(0, -1)).source.slice(1, -1)}(/|$)`, 'i')
    if (!s.includes('/')) return new RegExp(`(^|/)${globToRegExp(s).source.slice(1, -1)}$`, 'i')
    return globToRegExp(s.replace(/^\.\//, ''))
  })

// Write allowlist paths as regexes gitleaks understands (Go syntax: case-insensitive starts with (?i)), for gitleaks' rules file
export const allowSources = (globs: string[]): string[] =>
  [...DEFAULT_ALLOW, ...allowExtra(globs)].map(re => `${re.flags.includes('i') ? '(?i)' : ''}${re.source}`)

function allowFrom(root: string, win: boolean, globs: string[]): (path: string) => boolean {
  const extra = allowExtra(globs)
  return (path: string): boolean => {
    const rel = relTo(root, slash(path), win)
    return DEFAULT_ALLOW.some(re => re.test(rel)) || extra.some(re => re.test(rel))
  }
}

async function readConfig($: E$, root: string, problems: string[]): Promise<Config> {
  const cfg: Config = { secretFiles: [], storeFile: '.secretguard/secrets.env', allowPaths: [], rules: [], gitHooks: true }
  const text = await readText($, `${root}/.secretguard.json`)
  if (text === undefined) return cfg
  try {
    const raw = JSON.parse(text) as Record<string, unknown>
    const list = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x !== '') : [])
    cfg.secretFiles = list(raw.secretFiles)
    cfg.allowPaths = list(raw.allowPaths)
    cfg.rules = list(raw.rules)
    cfg.gitHooks = raw.gitHooks !== false
    if (typeof raw.storeFile === 'string' && raw.storeFile !== '') cfg.storeFile = raw.storeFile
  } catch {
    // If the config cannot be understood, we do not know which secrets files the project registers: do not limp along on the default config; block directly and wait for a person to fix it
    throw new GuardError('项目根的 .secretguard.json 不是合法的 JSON，读不出项目登记了哪些密钥文件。修好它（或先删掉）再继续；修好之前为了不漏密钥，对话和工具调用都会被拦下')
  }
  return cfg
}

// Environment variables whose names look like secrets (ANTHROPIC_API_KEY, GITHUB_TOKEN...): env / printenv would leak them, so register them too
async function readEnvSecrets($: E$, rules: RuleSet, win: boolean): Promise<{ value: string; label: string }[]> {
  const out: { value: string; label: string }[] = []
  for (const argv of win ? [['cmd', '/d', '/c', 'set'], ['env']] : [['env']]) {
    try {
      const r = await $.process.run(argv, { timeoutMs: 5000 })
      if (r.exitCode !== 0) continue
      for (const line of r.stdout.split(/\r?\n/)) {
        const eq = line.indexOf('=')
        if (eq <= 0) continue
        const name = line.slice(0, eq)
        const value = line.slice(eq + 1)
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) continue
        const byRule = scanRules(rules, `${name}=${value}`).length > 0
        if ((isSecretName(name) || byRule) && envWorthGuarding(name, value, byRule)) {
          out.push({ value: urlPassword(value) ?? value, label: `环境变量 ${name}` })
        }
      }
      return out
    } catch {
      // Try the next way of asking
    }
  }
  return out
}

function parseSecretFile(file: SecretFile, text: string, rules: RuleSet, label: string): void {
  file.values = []
  file.entries = []
  file.short = 0
  const add = (value: string, what: string): void => {
    if (value.length < 6) file.short += 1
    else if (!file.values.some(v => v.value === value)) file.values.push({ value, label: what })
  }
  if (hasPrivateKey(text)) {
    for (const line of privateKeyLines(text)) add(line, `私钥 ${label}`)
    if (file.kind === 'pem') return
  }
  if (file.kind === 'aws') {
    for (const v of parseAwsCredentials(text)) add(v.value, v.label)
    return
  }
  if (file.kind === 'dotenv') {
    file.entries = parseDotenv(text)
    for (const e of file.entries) {
      const byRule = scanRules(rules, `${e.key}=${e.value}`).length > 0
      const pass = urlPassword(e.value)
      if (pass !== undefined && pass.length >= 6) add(pass, e.key)
      if (worthGuarding(e.key, e.value, byRule)) add(e.value, e.key)
      else if (e.value !== '' && e.value.length < 6 && isSecretName(e.key)) file.short += 1
    }
  }
  // Whatever the format, register everything the rules recognize (tokens in JSON, YAML, ini)
  for (const h of scanRules(rules, text, file.abs)) add(text.slice(h.secretStart, h.secretEnd), `${label} ${h.rule}`)
}

// Take out of the store file what an earlier version stored by mistake (paths, session ids). Whether or not the write goes through, what is returned no longer has them.
async function pruneStore($: E$, storeAbs: string, text: string): Promise<string> {
  const cut = dropDotenv(text, ambientLeftover)
  if (cut.dropped.length === 0) return text
  try {
    const s = await $.fs.stat(storeAbs)
    // Someone else changed the file in between: leave it, the next load tries again
    if ((await $.fs.read(storeAbs)) === text) await $.fs.write(storeAbs, cut.text, { ifVersion: s.version ?? 0 })
  } catch {
    // Cannot write: the entries are still left out of this session
  }
  return cut.text
}

async function refresh($: E$, st: State, cfg: Config): Promise<boolean> {
  const { root, home, win } = st
  const want: { abs: string; kind: FileKind; deny: boolean; why: string }[] = []
  const push = (abs: string, kind: FileKind, deny: boolean, why: string): void => {
    if (!want.some(w => pathKey(w.abs, win) === pathKey(abs, win))) want.push({ abs, kind, deny, why })
  }
  push(st.storeAbs, 'dotenv', true, 'secretguard 存密钥的文件')
  const kindOf = (abs: string): FileKind => {
    const b = baseOf(abs).toLowerCase()
    return b === 'credentials' ? 'aws' : /\.(pem|key|p8|ppk)$/.test(b) || /^id_/.test(b) ? 'pem' : /\.(json|ya?ml|toml|ini|xml|conf|cfg|properties|npmrc)$/.test(b) ? 'scan' : 'dotenv'
  }
  for (const f of cfg.secretFiles) {
    const abs = resolvePath(root, f, home, win)
    if (!hasGlob(f)) {
      push(abs, kindOf(abs), true, '.secretguard.json 里登记的密钥文件')
      continue
    }
    // A wildcard only applies to the file-name segment (deploy/keys/*.pem); a wildcard in the directory segment is not expanded, and is recorded as a problem so people see it
    const dir = dirOf(abs)
    if (hasGlob(dir)) {
      const said = `.secretguard.json 的 secretFiles 里「${f}」目录那一段带通配，没法展开（只认文件名那一段的通配），这一条没生效`
      if (!st.problems.includes(said)) st.problems.push(said)
      continue
    }
    const name = globToRegExp(pathKey(baseOf(abs), win))
    try {
      for (const e of await $.fs.list(dir)) {
        if (e.kind === 'file' && name.test(pathKey(e.name, win))) push(`${dir}/${e.name}`, kindOf(e.name), true, '.secretguard.json 里登记的密钥文件')
      }
    } catch {
      // The directory does not exist yet: register once it exists
    }
  }
  try {
    for (const e of await $.fs.list(root)) {
      if (e.kind === 'file' && ENV_FILE.test(e.name) && !NOT_SECRET_ENV.test(e.name)) push(`${root}/${e.name}`, 'dotenv', true, '项目根下的 .env 文件')
    }
  } catch {
    // If the project root cannot be listed, ignore .env
  }
  if (home !== '') {
    push(`${home}/.aws/credentials`, 'aws', true, 'AWS 凭证文件')
    try {
      for (const e of await $.fs.list(`${home}/.ssh`)) {
        if (e.kind === 'file' && e.size <= 65536 && !NOT_KEY_FILE.test(e.name)) push(`${home}/.ssh/${e.name}`, 'pem', true, 'SSH 私钥')
      }
    } catch {
      // No .ssh
    }
    for (const n of ['.netrc', '_netrc', '.git-credentials']) push(`${home}/${n}`, 'scan', true, '凭证文件')
    for (const n of ['.npmrc', '.pypirc', '.docker/config.json', '.config/gh/hosts.yml']) push(`${home}/${n}`, 'scan', false, '带令牌的配置文件')
  }

  // Ask for each file's modification time together (asking one by one costs twenty-odd milliseconds more for twenty or thirty files)
  const stamps = await Promise.all(want.map(w => stampOf($, w.abs)))
  let changed = false
  const next: SecretFile[] = []
  for (let i = 0; i < want.length; i += 1) {
    const w = want[i]!
    const key = pathKey(w.abs, win)
    const old = st.files.find(f => f.key === key)
    const stamp = stamps[i]
    if (stamp === undefined) {
      // The file that stores secrets has not been created yet: reserve a slot, and both refusing reads and registering recognize it
      if (w.abs === st.storeAbs) {
        if (old !== undefined && old.stamp === '') next.push(old)
        else {
          changed = true
          next.push({ ...w, key, stamp: '', values: [], entries: [], short: 0 })
        }
      }
      continue
    }
    if (old !== undefined && old.stamp === stamp) {
      next.push(old)
      continue
    }
    changed = true
    const file: SecretFile = { ...w, key, stamp, values: [], entries: [], short: 0 }
    const raw = await readText($, w.abs)
    const text = raw !== undefined && w.abs === st.storeAbs ? await pruneStore($, st.storeAbs, raw) : raw
    if (text === undefined) {
      st.problems.push(`${showPath(root, home, w.abs, win)} 读不了（太大或没权限），里面的值没登记上`)
    } else if (w.kind === 'pem' && !hasPrivateKey(text)) {
      // Files under .ssh that are not private keys: reserve a slot (no need to re-read next time), but they do not count as secrets files and may be read
      file.deny = false
    } else parseSecretFile(file, text, st.engine.rules, w.kind === 'dotenv' ? baseOf(w.abs) : tailOf(w.abs))
    next.push(file)
  }
  // Ones that existed before and are now gone (file deleted, removed from config) also count as changed
  if (!changed && st.files.some(f => !next.includes(f))) changed = true
  if (!changed) return false
  st.files = next
  const registry = new Registry()
  st.entries = new Map()
  for (const f of next) {
    for (const v of f.values) registry.add(v.value, v.label, f.kind !== 'pem')
    for (const e of f.entries) if (!st.entries.has(e.key) && e.value !== '') st.entries.set(e.key, e.value)
  }
  // Values stored from placeholders count as secrets whatever their names look like
  const store = next.find(f => f.abs === st.storeAbs)
  for (const e of store?.entries ?? []) if (!ambientLeftover(e.key, e.value)) registry.add(e.value, e.key)
  for (const v of envValues ?? []) registry.add(v.value, v.label)
  st.engine.registry = registry
  st.engine.names = st.entries
  return true
}

async function build($: E$): Promise<State> {
  const t0 = performance.now()
  rulesLoading ??= loadRuleFiles($)
  const loaded = await rulesLoading
  const root = slash(await $.session.root()).replace(/\/+$/, '')
  const home = slash((await $.env.get('USERPROFILE')) ?? (await $.env.get('HOME')) ?? '').replace(/\/+$/, '')
  const win = /^[A-Za-z]:/.test(root) || /^[A-Za-z]:/.test(home)
  const problems: string[] = []
  const cfg = await readConfig($, root, problems)
  let rules = loaded.rules
  for (const extra of cfg.rules) {
    const text = await readText($, resolvePath(root, extra, home, win))
    if (text === undefined) problems.push(`.secretguard.json 里写的规则文件 ${extra} 读不到`)
    else {
      try {
        // The project's own rules go after; make a copy, do not touch the shared one
        rules = loadRules(text, { rules: [...rules.rules], global: [...rules.global], skipped: [...rules.skipped] })
      } catch (e) {
        problems.push(`规则文件 ${extra} 读不懂：${(e as Error).message}`)
      }
    }
  }
  const storeAbs = resolvePath(root, cfg.storeFile, home, win)
  const saltPath = `${root}/.secretguard/salt`
  const savedSalt = (await readText($, saltPath))?.trim()
  const hasSalt = savedSalt !== undefined && /^[0-9a-f]{16,64}$/.test(savedSalt)
  const st: State = {
    engine: { rules, promptRules: loaded.promptRules, registry: new Registry(), salt: hasSalt ? savedSalt : randomSalt() },
    root, home, win, storeAbs, files: [], entries: new Map(),
    allow: allowFrom(root, win, cfg.allowPaths),
    cfg,
    problems, saltSaved: hasSalt, checkedAt: 0, loadMs: 0,
  }
  envValues ??= await readEnvSecrets($, rules, win)
  stateCfg = cfg
  await refresh($, st, cfg)
  st.checkedAt = Date.now()
  st.loadMs = performance.now() - t0
  return st
}

let stateCfg: Config | undefined

// Every hook asks for this first. The secrets file is cached by modification time, rechecked for changes at most every 1.5 seconds.
export function ready($: E$, force = false): Promise<State> {
  const run = chain.then(async () => {
    if (state === undefined || force) {
      state = await build($)
      return state
    }
    if (Date.now() - state.checkedAt > 1500) {
      // If the project config changed, start over completely
      const cfgNow = await readConfig($, state.root, [])
      if (JSON.stringify(cfgNow) !== JSON.stringify(stateCfg)) {
        state = await build($)
        return state
      }
      await refresh($, state, cfgNow)
      state.checkedAt = Date.now()
    }
    return state
  })
  chain = run.catch(() => undefined)
  return run
}

// For tests: clear the module-level cache
export function resetForTest(): void {
  rulesLoading = undefined
  state = undefined
  envValues = undefined
  stateCfg = undefined
  chain = Promise.resolve()
}

const GITIGNORE = '# secretguard 的密钥和盐，整个目录不进 git\n*\n'

async function ensureOwnDir($: E$, st: State): Promise<void> {
  const ignore = `${st.root}/.secretguard/.gitignore`
  if (!(await $.fs.exists(ignore).catch(() => false))) await $.fs.write(ignore, GITIGNORE)
}

// Save the salt the first time something is really masked, so that fingerprints of the same value stay consistent afterward
export async function saveSalt($: E$, st: State): Promise<void> {
  if (st.saltSaved) return
  st.saltSaved = true
  try {
    await ensureOwnDir($, st)
    await $.fs.write(`${st.root}/.secretguard/salt`, `${st.engine.salt}\n`)
  } catch {
    // If it cannot be saved, use the in-memory one for this session
  }
}

// Append a new secret to the end of the secrets file. Read then write with a version number; if someone else touched the file while writing, start over, so others' changes are not overwritten.
export async function storeSecrets($: E$, st: State, items: { name: string; value: string }[]): Promise<void> {
  if (items.length === 0) return
  if (pathKey(dirOf(st.storeAbs), st.win) === pathKey(`${st.root}/.secretguard`, st.win)) await ensureOwnDir($, st)
  for (let attempt = 0; ; attempt += 1) {
    let version = 0
    let text = ''
    try {
      const s = await $.fs.stat(st.storeAbs)
      version = s.version ?? 0
      text = await $.fs.read(st.storeAbs)
    } catch {
      version = 0
    }
    let next = text
    for (const it of items) next = appendDotenv(next, it.name, it.value)
    const res = await $.fs.write(st.storeAbs, next, { ifVersion: version })
    if (res.isSet) break
    if (attempt >= 4) throw new Error('存密钥的文件一直在被别的程序改，写不进去')
  }
  for (const it of items) {
    st.entries.set(it.name, it.value)
    st.engine.registry.add(it.value, it.name)
  }
  // Next time in, re-read this file so the cache matches reality
  st.checkedAt = 0
}

// Whether a path is a registered secrets file (the kind that refuses reads). Compare the spelling first, then ask the file system where it actually lands (symlinks, case aliases).
export async function secretFileAt($: E$, st: State, cwd: string, raw: string): Promise<SecretFile | undefined> {
  const abs = resolvePath(cwd, raw, st.home, st.win)
  const key = pathKey(abs, st.win)
  const direct = st.files.find(f => f.deny && f.key === key)
  if (direct !== undefined) return direct
  try {
    const s = await $.fs.stat(abs, { resolve: true })
    if (s.realPath !== undefined) {
      const real = pathKey(slash(s.realPath), st.win)
      return st.files.find(f => f.deny && f.key === real)
    }
  } catch {
    // A path that does not exist is not a secrets file
  }
  return undefined
}

export const namesIn = (st: State, max = 12): string => {
  const names = [...st.entries.keys()]
  return names.length === 0 ? '（还没有）' : names.slice(0, max).join('、') + (names.length > max ? ` 等 ${names.length} 个` : '')
}
