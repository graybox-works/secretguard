// Understand a shell command just well enough: split it into simple commands, recognize git commit / push and the ways of skipping hooks, and find which files are being printed.
// This is not a full shell parser; whenever unsure, lean toward "assume it is" (better to scan once more or block once more).

export type Simple = {
  argv: string[]
  // leading A=b environment variables
  env: string[]
  // < file
  inputs: string[]
}

const WRAPPERS = new Set(['sudo', 'command', 'env', 'time', 'nohup', 'exec', 'nice', 'ionice', 'winpty', 'stdbuf', 'timeout', 'xargs', 'builtin', 'doas', 'setsid', 'chronic'])
const SHELLS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'fish', 'cmd', 'pwsh', 'powershell', 'wsl'])

export const baseName = (cmd: string): string =>
  cmd.replace(/\\/g, '/').split('/').pop()!.toLowerCase().replace(/\.(exe|cmd|bat|com|ps1)$/, '')

// Tokenize: handle single and double quotes and backslashes; && || ; | & newline ( ) { } start a new command; so do the contents of $( and backticks
function split(command: string): Simple[] {
  const out: Simple[] = []
  let words: string[] = []
  let inputs: string[] = []
  let word = ''
  let has = false
  let wantInput = false
  let skipNext = false
  const endWord = (): void => {
    if (!has) return
    if (skipNext) skipNext = false
    else if (wantInput) {
      inputs.push(word)
      wantInput = false
    } else words.push(word)
    word = ''
    has = false
  }
  const endCmd = (): void => {
    endWord()
    wantInput = false
    skipNext = false
    if (words.length > 0 || inputs.length > 0) {
      const env: string[] = []
      while (words.length > 0 && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0]!)) env.push(words.shift()!)
      out.push({ argv: words, env, inputs })
    }
    words = []
    inputs = []
  }
  let i = 0
  const n = command.length
  while (i < n) {
    const c = command[i]!
    if (c === "'") {
      const end = command.indexOf("'", i + 1)
      word += command.slice(i + 1, end < 0 ? n : end)
      has = true
      i = end < 0 ? n : end + 1
    } else if (c === '"') {
      i += 1
      has = true
      while (i < n && command[i] !== '"') {
        if (command[i] === '\\' && i + 1 < n && /["\\$`\n]/.test(command[i + 1]!)) {
          word += command[i + 1]
          i += 2
        } else {
          word += command[i]
          i += 1
        }
      }
      i += 1
    } else if (c === '\\' && i + 1 < n) {
      if (command[i + 1] !== '\n') {
        word += command[i + 1]
        has = true
      }
      i += 2
    } else if (c === '$' && command[i + 1] === '(') {
      // $(…) contains another command; $(<file) reads a file
      endWord()
      if (command[i + 2] === '<') {
        wantInput = true
        i += 3
      } else {
        endCmd()
        i += 2
      }
    } else if (c === '<' && command[i + 1] === '(') {
      endCmd()
      i += 2
    } else if (c === '`' || c === ';' || c === '\n' || c === '(' || c === ')' || c === '{' || c === '}') {
      endCmd()
      i += 1
    } else if (c === '&' || c === '|') {
      // 2>&1, >&2 and the like are not separators
      if (c === '&' && (command[i - 1] === '>' || command[i - 1] === '<')) {
        word += c
        has = true
        i += 1
      } else {
        endCmd()
        i += command[i + 1] === c ? 2 : 1
      }
    } else if (c === '<') {
      endWord()
      if (command[i + 1] === '<') {
        // here-doc / here-string: the word after it is not a file
        i += command[i + 2] === '<' ? 3 : 2
        skipNext = true
      } else {
        wantInput = true
        i += 1
      }
    } else if (c === '>') {
      // strip the file descriptor digits stuck to the front
      if (has && /^\d+$/.test(word)) {
        word = ''
        has = false
      }
      endWord()
      i += command[i + 1] === '>' ? 2 : 1
      if (command[i] === '&') {
        // >&2: skip the digits stuck to it
        i += 1
        while (i < n && /[\d-]/.test(command[i]!)) i += 1
      } else skipNext = true
    } else if (c === ' ' || c === '\t' || c === '\r') {
      endWord()
      i += 1
    } else if (c === '#' && !has) {
      const end = command.indexOf('\n', i)
      i = end < 0 ? n : end
    } else {
      word += c
      has = true
      i += 1
    }
  }
  endCmd()
  return out
}

// Shell-wrapper options that take a value after them (sudo -u app, xargs -n 1): the value is not the real command, skip it too
const WRAPPER_VALUE: Record<string, RegExp> = {
  sudo: /^(-[ugCDhpRrTtU]|--(user|group|chdir|host|prompt|role|type|other-user|close-from))$/,
  doas: /^-[uC]$/,
  env: /^(-[uCS]|--(unset|chdir|split-string))$/,
  nice: /^(-n|--adjustment)$/,
  ionice: /^-[cnp]$/,
  timeout: /^(-[ks]|--(kill-after|signal))$/,
  xargs: /^(-[aEeIiLlnPsd]|--(arg-file|delimiter|max-args|max-procs|replace|max-lines|max-chars))$/,
  stdbuf: /^-[ioe]$/,
  time: /^-[fo]$/,
  exec: /^-a$/,
}

// PowerShell -EncodedCommand: UTF-16 text wrapped in Base64; decode it and look again
function decodeEncodedCommand(b64: string): string {
  try {
    const bin = atob(b64)
    let out = ''
    for (let i = 0; i + 1 < bin.length; i += 2) out += String.fromCharCode(bin.charCodeAt(i) | (bin.charCodeAt(i + 1) << 8))
    return out
  } catch {
    return ''
  }
}

// Strip wrappers such as sudo / env A=b / time … to expose the real command
function unwrap(s: Simple): Simple {
  const argv = [...s.argv]
  const env = [...s.env]
  for (let guard = 0; guard < 8 && argv.length > 0; guard += 1) {
    const b = baseName(argv[0]!)
    if (!WRAPPERS.has(b)) break
    argv.shift()
    // the wrapper's own options and A=b
    while (argv.length > 0 && (/^-/.test(argv[0]!) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(argv[0]!) || (b === 'timeout' && /^\d/.test(argv[0]!)))) {
      const w = argv.shift()!
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) env.push(w)
      else if (WRAPPER_VALUE[b]?.test(w) === true && argv.length > 0) argv.shift()
    }
  }
  return { argv, env, inputs: s.inputs }
}

// All simple commands in one command, including those inside bash -c "…" and eval "…"
export function simples(command: string, depth = 0): Simple[] {
  const out: Simple[] = []
  for (const raw of split(command)) {
    const s = unwrap(raw)
    out.push(s)
    if (depth >= 3 || s.argv.length === 0) continue
    const b = baseName(s.argv[0]!)
    if (SHELLS.has(b)) {
      const at = s.argv.findIndex((a, i) => i > 0 && /^(-[a-zA-Z]*c|\/c|\/k|-command)$/i.test(a))
      const enc = s.argv.findIndex((a, i) => i > 0 && /^-(e|ec|enc|enco|encodedcommand)$/i.test(a))
      const inner = enc >= 0 && (b === 'pwsh' || b === 'powershell')
        ? decodeEncodedCommand(s.argv[enc + 1] ?? '')
        : at >= 0 ? s.argv.slice(at + 1).join(' ') : b === 'wsl' ? s.argv.slice(1).join(' ') : ''
      if (inner !== '') out.push(...simples(inner, depth + 1))
    } else if (b === 'eval') {
      out.push(...simples(s.argv.slice(1).join(' '), depth + 1))
    } else if (b === 'find') {
      const at = s.argv.findIndex(a => /^-(exec|execdir|ok)$/.test(a))
      if (at >= 0) out.push(...simples(s.argv.slice(at + 1).filter(a => a !== ';' && a !== '+').join(' '), depth + 1))
    }
  }
  return out
}

// ---- git ----

export type GitCall = {
  sub: string
  args: string[]
  // directories given by git -C (there may be several; later ones are relative to earlier ones)
  dirs: string[]
  // why this counts as "skipping hooks"; undefined if it does not
  bypass?: string
}

const GLOBAL_WITH_VALUE = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--super-prefix', '--config-env', '--attr-source'])
const COMMIT_VALUE_SHORT = 'mFCctuS'
const COMMIT_VALUE_LONG = new Set(['--message', '--file', '--author', '--date', '--template', '--fixup', '--squash', '--reuse-message', '--reedit-message', '--cleanup', '--pathspec-from-file', '--trailer', '--gpg-sign'])
const HOOK_ENV = /^(HUSKY|HUSKY_SKIP_HOOKS|LEFTHOOK|SKIP|PRE_COMMIT_ALLOW_NO_CONFIG|GIT_CONFIG_COUNT|GIT_CONFIG_PARAMETERS|GIT_CONFIG_GLOBAL|GIT_CONFIG_NOSYSTEM)=/

export function gitCall(s: Simple): GitCall | undefined {
  if (s.argv.length === 0 || baseName(s.argv[0]!) !== 'git') return undefined
  const dirs: string[] = []
  let bypass: string | undefined
  let i = 1
  while (i < s.argv.length) {
    const a = s.argv[i]!
    if (!a.startsWith('-')) break
    const eq = a.indexOf('=')
    const name = a.startsWith('--') && eq > 0 ? a.slice(0, eq) : a
    const takesValue = GLOBAL_WITH_VALUE.has(name) && !(a.startsWith('--') && eq > 0)
    const value = a.startsWith('--') && eq > 0 ? a.slice(eq + 1) : takesValue ? (s.argv[i + 1] ?? '') : ''
    if (name === '-C') dirs.push(value)
    if (name === '-c' && /^core\.hookspath\s*=/i.test(value)) bypass = '用 -c core.hooksPath 换掉了检查'
    if (name === '--exec-path' && value !== '') bypass = '用 --exec-path 换掉了 git 自己的程序'
    i += takesValue ? 2 : 1
  }
  const sub = s.argv[i]
  if (sub === undefined) return undefined
  const args = s.argv.slice(i + 1)
  const envSkip = s.env.find(e => HOOK_ENV.test(e))
  if (envSkip !== undefined) bypass = `用环境变量 ${envSkip.split('=')[0]} 关掉了检查`
  const call: GitCall = { sub, args, dirs }
  if (bypass !== undefined) call.bypass = bypass
  return call
}

export type CommitShape = { noVerify: boolean; all: boolean; hasPaths: boolean; dryRun: boolean }

export function commitShape(args: string[]): CommitShape {
  const shape: CommitShape = { noVerify: false, all: false, hasPaths: false, dryRun: false }
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i]!
    if (a === '--') {
      shape.hasPaths = shape.hasPaths || i + 1 < args.length
      break
    }
    if (a.startsWith('--')) {
      const name = a.split('=')[0]!
      if (name === '--no-verify') shape.noVerify = true
      else if (name === '--all') shape.all = true
      else if (name === '--dry-run') shape.dryRun = true
      else if (name === '--include' || name === '--only') shape.hasPaths = true
      if (COMMIT_VALUE_LONG.has(name) && !a.includes('=') && name !== '--gpg-sign') i += 1
    } else if (a.startsWith('-') && a.length > 1) {
      // short options can be combined (-anm "msg"); once one takes a value, everything after it is that value
      for (let j = 1; j < a.length; j += 1) {
        const f = a[j]!
        if (f === 'n') shape.noVerify = true
        else if (f === 'a') shape.all = true
        else if (f === 'i' || f === 'o') shape.hasPaths = true
        if (COMMIT_VALUE_SHORT.includes(f)) {
          if (j === a.length - 1 && f !== 'S' && f !== 'u') i += 1
          break
        }
      }
    } else shape.hasPaths = true
  }
  return shape
}

export type PushShape = { noVerify: boolean; dryRun: boolean; wide: boolean; refs: string[]; isDelete: boolean }

export function pushShape(args: string[]): PushShape {
  const shape: PushShape = { noVerify: false, dryRun: false, wide: false, refs: [], isDelete: false }
  const positional: string[] = []
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i]!
    if (a === '--no-verify') shape.noVerify = true
    else if (a === '--dry-run' || a === '-n') shape.dryRun = true
    else if (a === '--all' || a === '--mirror' || a === '--tags' || a === '--branches' || a === '--follow-tags') shape.wide = true
    else if (a === '--delete' || a === '-d') shape.isDelete = true
    else if (a === '-o' || a === '--push-option' || a === '--repo' || a === '--receive-pack' || a === '--exec') i += 1
    else if (!a.startsWith('-')) positional.push(a)
  }
  // the first is the remote, the rest are what to push; for src:dst, take the src half
  for (const ref of positional.slice(1)) {
    const src = ref.replace(/^\+/, '').split(':')[0]!
    if (src === '') shape.isDelete = true
    else shape.refs.push(src)
  }
  return shape
}

// Variables assigned and then used in the same command (G=git; $G commit …): substitute the value back before splitting, so a variable cannot be used to get around the check.
// Only literal simple assignments are handled; values that still contain $ or are computed are not expanded (those fall to the literal safety net below).
export function expandVars(command: string): string {
  const vars = new Map<string, string>()
  const assign = /(?:^|[\s;&|(])\$?([A-Za-z_]\w*)\s?=\s?(?:"([^"$`\\]*)"|'([^']*)'|([^\s;&|()$`"'\\]+))(?=$|[\s;&|)])/g
  for (const m of command.matchAll(assign)) vars.set(m[1]!, m[2] ?? m[3] ?? m[4] ?? '')
  if (vars.size === 0) return command
  return command.replace(/\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))(?!\s?=)/g, (all, a?: string, b?: string) => vars.get(a ?? b ?? '') ?? all)
}

// Whether this command looks like it carries a git commit / push that was not split out above (hidden in an alias, script or variable): scan again literally
export const looksLikeGit = (command: string, sub: 'commit' | 'push'): boolean =>
  // the program name must be followed by a blank, and the subcommand must be a word of its own (a hooks file path is neither)
  new RegExp(`\\bgit(?:\\.exe)?["']?\\s[^\\n;|&]*(?<![\\w-])${sub}(?![\\w-])`).test(command)

// ---- printing files ----

const PRINTERS = new Set([
  'cat', 'tac', 'nl', 'less', 'more', 'most', 'head', 'tail', 'bat', 'batcat', 'type', 'strings', 'xxd', 'od', 'hexdump', 'hd',
  'base64', 'base32', 'sed', 'awk', 'gawk', 'mawk', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack', 'cut', 'sort', 'uniq', 'tee',
  'cp', 'mv', 'scp', 'rsync', 'dd', 'paste', 'column', 'fold', 'fmt', 'pr', 'rev', 'expand', 'diff', 'cmp', 'comm', 'jq', 'yq',
  'python', 'python3', 'py', 'node', 'bun', 'deno', 'perl', 'ruby', 'php', 'curl', 'wget', 'nc', 'ncat', 'openssl', 'gpg',
  'zip', 'tar', '7z', 'gzip', 'xz', 'zstd', 'vim', 'vi', 'nano', 'view', 'ed', 'printf', 'echo', 'source', '.', 'tr', 'iconv',
  'get-content', 'gc', 'select-string', 'sls', 'findstr', 'find', 'install', 'ln', 'clip', 'pbcopy', 'xclip', 'xsel', 'git',
  'md5sum', 'sha1sum', 'sha256sum', 'certutil', 'copy', 'xcopy', 'robocopy', 'import-csv', 'out-file', 'set-clipboard',
])
// These only "use" the file and do not print its contents out, so let them through (if the contents do get printed, the post-execution layer still masks them)
const USERS = new Set(['source', '.', 'ln', 'md5sum', 'sha1sum', 'sha256sum', 'install'])

// Words in this simple command that may be "files to read": every argument of a print-type command (with @ and --opt= prefixes removed), plus what is redirected in with <
export function readCandidates(s: Simple): string[] {
  const out: string[] = [...s.inputs]
  if (s.argv.length === 0) return out
  const b = baseName(s.argv[0]!)
  if (!PRINTERS.has(b) || USERS.has(b)) return out
  // for git, look only at the subcommands that print file contents
  if (b === 'git') {
    const call = gitCall(s)
    if (call === undefined || !/^(show|diff|cat-file|grep|blame|log|add|stash)$/.test(call.sub)) return out
  }
  for (const a of s.argv.slice(1)) {
    if (a.startsWith('-')) {
      const eq = a.indexOf('=')
      if (eq > 0) out.push(a.slice(eq + 1).replace(/^@/, ''))
      // -d@file, -T file written stuck together
      const stuck = /^-[A-Za-z]@?(.+)$/.exec(a)
      if (stuck) out.push(stuck[1]!)
      continue
    }
    out.push(a.replace(/^@/, '').replace(/^[A-Za-z_]+=@?/, ''))
    // paths inside a one-line script: open('x'), readFileSync("x")
    for (const m of a.matchAll(/["'`]([^"'`\s]{2,200})["'`]/g)) out.push(m[1]!)
  }
  return out.filter(x => x !== '' && x !== '-')
}

// Glob (* ? [..] **) to regex, to compare against the registered secret file paths
export function globToRegExp(glob: string): RegExp {
  let re = ''
  for (let i = 0; i < glob.length; i += 1) {
    const c = glob[i]!
    if (c === '*') {
      if (glob[i + 1] === '*') {
        re += '.*'
        i += 1
      } else re += '[^/]*'
    } else if (c === '?') re += '[^/]'
    else if (c === '[') {
      const end = glob.indexOf(']', i + 1)
      if (end < 0) re += '\\['
      else {
        re += `[${glob.slice(i + 1, end).replace(/\\/g, '\\\\').replace(/^!/, '^')}]`
        i = end
      }
    } else if (c === '{') {
      const end = glob.indexOf('}', i + 1)
      if (end < 0) re += '\\{'
      else {
        re += `(?:${glob.slice(i + 1, end).split(',').map(p => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`
        i = end
      }
    } else re += c.replace(/[.+^${}()|\\]/g, '\\$&')
  }
  try {
    return new RegExp(`^${re}$`, 'i')
  } catch {
    // Not a glob after all (a sed expression, a piece of code with brackets): compare it as written
    return new RegExp(`^${glob.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'i')
  }
}

export const hasGlob = (s: string): boolean => /[*?[{]/.test(s)

// ---- placeholder to real value ----

const PH_AT = /^\{\{secret:([A-Za-z_][A-Za-z0-9_.-]*)\}\}/
const PH_ALL = /\{\{secret:([A-Za-z_][A-Za-z0-9_.-]*)\}\}/g

export type Filled = { command: string; env: Record<string, string> }

// Bash: replace {{secret:name}} in the command with a reference to an environment variable; the real value is handed to the child process through the environment.
// This way the value is not spliced into the command text (a $ ` " or space in the value is not interpreted again by the shell and cannot break the command) and does not show up on the process command line.
// Depending on which kind of quote the placeholder sits in, replace it with the form that can read the variable there:
//   unquoted    ->  "${V}"          inside double quotes  ->  ${V}
//   inside single quotes  ->  '"${V}"' (close the single quote, attach the variable in double quotes, reopen the single quote)
//   body of <<EOF ->  ${V}          body of <<'EOF' (copied as is, variables not expanded) -> the value can only be written in directly
// A name for which valueOf returns undefined is left as it is.
export function fillBash(command: string, valueOf: (name: string) => string | undefined): Filled {
  const env: Record<string, string> = {}
  const varOf = new Map<string, string>()
  const ref = (name: string): string | undefined => {
    const v = valueOf(name)
    if (v === undefined) return undefined
    let id = varOf.get(name)
    if (id === undefined) {
      id = `__SG_${varOf.size}`
      varOf.set(name, id)
      env[id] = v
    }
    return id
  }
  type Ctx = { kind: 'top' | 'dq' | 'sub' | 'bt'; depth: number }
  const stack: Ctx[] = [{ kind: 'top', depth: 0 }]
  let heredocs: { delim: string; literal: boolean; tabs: boolean }[] = []
  let quote: '' | 'sq' | 'ansi' = ''
  let out = ''
  let i = 0
  const n = command.length
  while (i < n) {
    const c = command[i]!
    const top = stack[stack.length - 1]!
    if (c === '{' && command.startsWith('{{secret:', i)) {
      const m = PH_AT.exec(command.slice(i, i + 160))
      const id = m === null ? undefined : ref(m[1]!)
      if (m !== null && id !== undefined) {
        out += quote === 'sq' ? `'"\${${id}}"'` : quote === 'ansi' ? `'"\${${id}}"$'` : top.kind === 'dq' ? `\${${id}}` : `"\${${id}}"`
        i += m[0].length
        continue
      }
    }
    if (quote === 'sq') {
      if (c === "'") quote = ''
      out += c
      i += 1
      continue
    }
    if (quote === 'ansi') {
      if (c === '\\' && i + 1 < n) {
        out += c + command[i + 1]!
        i += 2
        continue
      }
      if (c === "'") quote = ''
      out += c
      i += 1
      continue
    }
    if (c === '\\' && i + 1 < n) {
      out += c + command[i + 1]!
      i += 2
      continue
    }
    if (top.kind === 'dq') {
      if (c === '$' && command[i + 1] === '(') {
        stack.push({ kind: 'sub', depth: 0 })
        out += '$('
        i += 2
        continue
      }
      if (c === '"') stack.pop()
      else if (c === '`') stack.push({ kind: 'bt', depth: 0 })
      out += c
      i += 1
      continue
    }
    // not inside quotes (outermost level, inside $( ), inside backticks)
    if (c === '#' && (i === 0 || /[\s;&|(]/.test(command[i - 1]!))) {
      // comment: copy as is up to the end of the line (quotes inside do not count)
      let eol = command.indexOf('\n', i)
      if (eol < 0) eol = n
      out += command.slice(i, eol).replace(PH_ALL, '(密钥)')
      i = eol
      continue
    }
    if (c === "'") quote = 'sq'
    else if (c === '$' && command[i + 1] === "'") {
      quote = 'ansi'
      out += "$'"
      i += 2
      continue
    } else if (c === '"') stack.push({ kind: 'dq', depth: 0 })
    else if (c === '$' && command[i + 1] === '(') {
      stack.push({ kind: 'sub', depth: 0 })
      out += '$('
      i += 2
      continue
    } else if (c === '`') {
      if (top.kind === 'bt') stack.pop()
      else stack.push({ kind: 'bt', depth: 0 })
    } else if (c === '(') top.depth += 1
    else if (c === ')') {
      if (top.kind === 'sub' && top.depth === 0) stack.pop()
      else if (top.depth > 0) top.depth -= 1
    } else if (c === '<' && command[i + 1] === '<' && command[i + 2] !== '<') {
      const m = /^<<(-?)[ \t]*(?:'([^'\n]+)'|"([^"\n]+)"|(\\?)([A-Za-z_][\w.-]*))/.exec(command.slice(i, i + 200))
      if (m !== null) {
        heredocs.push({ delim: m[2] ?? m[3] ?? m[5]!, literal: m[2] !== undefined || m[3] !== undefined || m[4] === '\\', tabs: m[1] === '-' })
        out += m[0]
        i += m[0].length
        continue
      }
    } else if (c === '\n' && heredocs.length > 0) {
      out += c
      i += 1
      for (const h of heredocs) {
        while (i < n) {
          let eol = command.indexOf('\n', i)
          if (eol < 0) eol = n
          const line = command.slice(i, eol)
          const tail = eol < n ? '\n' : ''
          i = Math.min(n, eol + 1)
          if ((h.tabs ? line.replace(/^\t+/, '') : line).replace(/\r$/, '') === h.delim) {
            out += line + tail
            break
          }
          out += line.replace(PH_ALL, (all: string, name: string) => {
            if (h.literal) return valueOf(name) ?? all
            const id = ref(name)
            return id === undefined ? all : `\${${id}}`
          }) + tail
        }
      }
      heredocs = []
      continue
    }
    out += c
    i += 1
  }
  return { command: out, env }
}

// PowerShell: there is no single form that can be read inside every kind of quote, so escape the value according to the quote the placeholder sits in and write it in directly
//   inside single quotes: write ' as ''; inside double quotes: put ` in front of ` $ "; unquoted: wrap the whole thing in single quotes
export function fillPowerShell(command: string, valueOf: (name: string) => string | undefined): string {
  let quote: '' | 'sq' | 'dq' = ''
  let out = ''
  let i = 0
  const n = command.length
  while (i < n) {
    const c = command[i]!
    if (c === '{' && command.startsWith('{{secret:', i)) {
      const m = PH_AT.exec(command.slice(i, i + 160))
      const v = m === null ? undefined : valueOf(m[1]!)
      if (m !== null && v !== undefined) {
        out += quote === 'sq' ? v.replace(/'/g, "''") : quote === 'dq' ? v.replace(/[`$"]/g, x => `\`${x}`) : `'${v.replace(/'/g, "''")}'`
        i += m[0].length
        continue
      }
    }
    if (quote === 'sq') {
      if (c === "'") quote = ''
    } else if (quote === 'dq') {
      if (c === '`' && i + 1 < n) {
        out += c + command[i + 1]!
        i += 2
        continue
      }
      if (c === '"') quote = ''
    } else if (c === '`' && i + 1 < n) {
      out += c + command[i + 1]!
      i += 2
      continue
    } else if (c === "'") quote = 'sq'
    else if (c === '"') quote = 'dq'
    out += c
    i += 1
  }
  return out
}
