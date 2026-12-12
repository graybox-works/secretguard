// Registry: the original values in the secret files. Values go only into memory, and are compared as a whole when recognizing.
// This only handles parsing (dotenv, AWS credentials file, private key file) and comparison; reading files is done in hooks.

export type EnvEntry = { key: string; value: string }

const KEY_RE = /^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*=[ \t]*/

// dotenv: KEY=value; the value may be unquoted (up to end of line or " #"), single-quoted (as is, may span lines), double-quoted (handles \n \r \t \" \\, may span lines), or backtick-quoted
export function parseDotenv(text: string): EnvEntry[] {
  const out: EnvEntry[] = []
  const src = text.replace(/^\uFEFF/, '')
  let pos = 0
  while (pos < src.length) {
    let eol = src.indexOf('\n', pos)
    if (eol < 0) eol = src.length
    const line = src.slice(pos, eol)
    const m = KEY_RE.exec(line)
    if (m === null || /^[ \t]*#/.test(line)) {
      pos = eol + 1
      continue
    }
    const key = m[1]!
    const at = pos + m[0].length
    const q = src[at]
    if (q === '"' || q === "'" || q === '`') {
      let j = at + 1
      let value = ''
      let closed = false
      while (j < src.length) {
        const c = src[j]!
        if (q === '"' && c === '\\' && j + 1 < src.length) {
          const n = src[j + 1]!
          value += n === 'n' ? '\n' : n === 'r' ? '\r' : n === 't' ? '\t' : n
          j += 2
          continue
        }
        if (c === q) {
          closed = true
          break
        }
        value += c
        j += 1
      }
      if (closed) {
        out.push({ key, value })
        const next = src.indexOf('\n', j)
        pos = next < 0 ? src.length : next + 1
        continue
      }
      // quote not closed: treat as an unquoted single line
    }
    const raw = src.slice(at, eol).replace(/\r$/, '')
    const cut = raw.search(/[ \t]#/)
    out.push({ key, value: (cut < 0 ? raw : raw.slice(0, cut)).trim() })
    pos = eol + 1
  }
  return out
}

// Append a new KEY=value to the end of the file, leaving other lines untouched by a single character; the newline style follows the file
export function appendDotenv(text: string, key: string, value: string): string {
  const nl = /\r\n/.test(text) ? '\r\n' : '\n'
  const plain = /^[A-Za-z0-9_\-./+=:@%^,~]+$/.test(value)
  const quoted = plain
    ? value
    : !/['\r\n]/.test(value)
      ? `'${value}'`
      : `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\r/g, '\\r').replace(/\n/g, '\\n')}"`
  const head = text === '' || /\n$/.test(text) ? text : text + nl
  return `${head}${key}=${quoted}${nl}`
}

// Remove the single-line entries the check picks, leaving every other line untouched by a single character.
// A line is only removed when it is an entry of the file as a whole (not a line inside someone's multi-line value).
export function dropDotenv(text: string, drop: (key: string, value: string) => boolean): { text: string; dropped: string[] } {
  const top = new Set(parseDotenv(text).map(e => `${e.key}\u0000${e.value}`))
  const dropped: string[] = []
  const kept = text.split(/(?<=\n)/).filter(line => {
    const one = parseDotenv(line)
    if (one.length !== 1 || !top.has(`${one[0]!.key}\u0000${one[0]!.value}`) || !drop(one[0]!.key, one[0]!.value)) return true
    dropped.push(one[0]!.key)
    return false
  })
  return { text: kept.join(''), dropped }
}

// AWS credentials file (ini): aws_access_key_id / aws_secret_access_key / aws_session_token under each profile
export function parseAwsCredentials(text: string): { label: string; value: string }[] {
  const out: { label: string; value: string }[] = []
  let profile = 'default'
  for (const line of text.split(/\r?\n/)) {
    const sec = /^\s*\[([^\]]+)\]/.exec(line)
    if (sec) {
      profile = sec[1]!.trim()
      continue
    }
    const kv = /^\s*(aws_access_key_id|aws_secret_access_key|aws_session_token)\s*=\s*(\S+)/i.exec(line)
    if (kv) out.push({ label: `aws ${profile} ${kv[1]!.toLowerCase()}`, value: kv[2]! })
  }
  return out
}

// Private key file: every line (if long enough) in the BEGIN … PRIVATE KEY block counts as a value to recognize, so that it is still recognized after a different layout or when only half of it is printed
export function privateKeyLines(text: string): string[] {
  const out: string[] = []
  const re = /-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----([\s\S]*?)-----END \1-----/g
  for (;;) {
    const m = re.exec(text)
    if (m === null) break
    for (const line of m[2]!.split(/\r?\n/)) {
      const t = line.trim()
      if (t.length >= 24 && /^[A-Za-z0-9+/=]+$/.test(t)) out.push(t)
    }
  }
  return out
}

export const hasPrivateKey = (text: string): boolean => /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(text)

// Password in a connection string: scheme://user:password@host
export const urlPassword = (value: string): string | undefined =>
  /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s:/@]*:([^\s@/]+)@/.exec(value)?.[1]

const SECRET_KEY = /(KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD|PASS|CREDENTIAL|CRED|SALT|SEED|MNEMONIC|PRIVATE|SIGNATURE|AUTH|COOKIE|SESSION|JWT|PEM|CERT|DSN|PIN|OTP|(?:^|_)PAT(?:_|$)|密码|口令|令牌|密钥|秘钥)/i
const PLAIN_KEY = /(HOST|HOSTNAME|PORT|URL|URI|ENDPOINT|USER|USERNAME|NAME|ENV|MODE|REGION|ZONE|PATH|DIR|FILE|LEVEL|DEBUG|TIMEOUT|ENABLED|VERSION|DOMAIN|EMAIL|ADDR|ADDRESS|BUCKET|DATABASE|SCHEMA|PREFIX|_IDS?|_DB|TZ|LANG|LOCALE)$/i
const BENIGN = /^(true|false|yes|no|on|off|null|none|nil|undefined|localhost|development|production|staging|test|testing|debug|info|warn|error|default|changeme|change_me|password|secret|example|placeholder|todo|xxx+|\*+|0+|1+)$/i

export const isSecretName = (key: string): boolean => SECRET_KEY.test(key)

// Whether a line value in a secret file is worth recognizing: recognize it if the name looks like a secret (from 6 characters); for names clearly not secrets (HOST, PORT, USER…), recognize only when a rule can recognize it;
// otherwise recognize it from 8 characters up if it is not a plain word. Too short ones are not recognized: masking "dev" or "5432" everywhere is worse than missing them.
// A connection string that carries no password is an address, not a secret: scheme://user@host/db, host=... user=... dbname=...
// Still a secret: a password or token after the user, a long random run anywhere (a token in the user slot or the path), a parameter named like a secret.
export function connWithoutPassword(value: string): boolean {
  const secretParam = /(?:^|[?&;\s])[\w. -]*(?:password|passwd|pwd|secret|token|key|sig|signature|credential|auth)[\w.-]*\s*=\s*[^&;\s]/i
  const url = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/(?:[^\s:/@?#]*(:[^\s@/]*)?@)?(\S*)$/.exec(value)
  if (url) {
    if ((url[1] ?? '').length > 1) return false
    const rest = value.slice(value.indexOf('://') + 3)
    if ((rest.match(/[A-Za-z0-9_-]{20,}/g) ?? []).some(run => /[A-Za-z]/.test(run) && /\d/.test(run))) return false
    return !secretParam.test(rest)
  }
  if (/(?:^|[\s;])(?:host|server|data source|dbname|database|user(?: id)?|uid)\s*=/i.test(value) && /=[^=]*[\s;][^=]*=/.test(value)) return !secretParam.test(value)
  return false
}

export function worthGuarding(key: string, value: string, ruleSaysSecret: boolean): boolean {
  if (value.length < 6 || BENIGN.test(value)) return false
  if (ruleSaysSecret) return true
  if (connWithoutPassword(value)) return false
  if (/^\$\{?[A-Za-z_]\w*\}?$/.test(value)) return false
  const plainKey = PLAIN_KEY.test(key) && !/(KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD)$/i.test(key.replace(/_?IDS?$/i, ''))
  if (SECRET_KEY.test(key) && !plainKey) return true
  if (plainKey) return false
  return value.length >= 8 && !/^[a-z]+$/i.test(value) && !/^\d{1,7}$/.test(value) && !/^[\w.-]+\.[a-z]{2,}(:\d+)?$/i.test(value)
}

// Words in a variable name that say "secret" outright, as opposed to ones that merely often go with one (SESSION, AUTH, COOKIE, CERT, PIN ...)
const STRONG_KEY = /(KEY|SECRET|TOKEN|PASSWORD|PASSWD|PASS|CREDENTIAL|CRED|PRIVATE|MNEMONIC|JWT|DSN|(?:^|_)PAT(?:_|$)|(?:^|_)PWD$|密码|口令|令牌|密钥|秘钥)/i
const PATH_VALUE = /^(?:[A-Za-z]:[\\/]|\\\\|\/(?:tmp|var|usr|home|Users|private|run|mnt|opt|etc|dev|proc|snap|Library|Applications|Volumes|[A-Za-z])\/)/
const UUID_LIST = /^(?:[\w.]{0,12}:)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:[,;: ][0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})*$/i

// The process environment (unlike a file the project declares as holding secrets) is full of values that only sound secret: the working directory (PWD),
// socket and authority file paths (SSH_AUTH_SOCK, XAUTHORITY), terminal and session ids (WT_SESSION, XDG_SESSION_TYPE, CLAUDE_CODE_..._SESSION_IDS).
// They turn up in paths and in what agents hand back, and masking them breaks both. So a value from there counts only when a rule recognizes it,
// or the name says secret outright and the value is not a path, or (for the softer names) the value itself is one long token that is not an id.
export function envWorthGuarding(name: string, value: string, ruleSaysSecret: boolean): boolean {
  if (!worthGuarding(name, value, ruleSaysSecret)) return false
  if (ruleSaysSecret) return true
  if (/^(?:OLD)?PWD$/i.test(name) || PATH_VALUE.test(value)) return false
  if (STRONG_KEY.test(name)) return true
  return value.length >= 20 && /^[A-Za-z0-9_+=.-]+$/.test(value) && /[A-Za-z]/.test(value) && /\d/.test(value) && !UUID_LIST.test(value)
}

// What an earlier version stored by mistake: a path or a list of ids that came from the process environment (the working directory, session ids) and was then met in a message.
// Such an entry in the store file is not a secret, and registering it masks every path and id it appears in.
export const ambientLeftover = (name: string, value: string): boolean =>
  (/^(?:OLD)?PWD$/i.test(name) || !STRONG_KEY.test(name)) && (PATH_VALUE.test(value) || UUID_LIST.test(value))

export type Known = { start: number; end: number; label: string; value: string }

const toBase64 = (s: string): string => {
  const bytes = new TextEncoder().encode(s)
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin)
}

// When a value is Base64-encoded embedded in longer content (the "user:password" of a Basic auth header, the extra newline from echo value | base64), what it encodes to
// depends on how many bytes are padded in front, giving three alignments in all. For each alignment take only the part that is "determined entirely by this value": drop the one or two characters next to other content at either end.
export function base64Fragments(value: string): string[] {
  const bytes = new TextEncoder().encode(value)
  const out: string[] = []
  for (let pad = 0; pad < 3; pad += 1) {
    let bin = '\u0000'.repeat(pad)
    for (const b of bytes) bin += String.fromCharCode(b)
    const full = btoa(bin).replace(/=+$/, '')
    const from = Math.ceil((pad * 8) / 6)
    const to = Math.floor(((pad + bytes.length) * 8) / 6)
    if (to - from >= 10) out.push(full.slice(from, to))
  }
  return out
}

type Item = { value: string; label: string; origin: string }

// Bucket number computed from the first three characters: when scanning text, check whether this bucket holds any registered value, and skip if not (most positions are skipped)
const slot = (a: number, b: number, c: number): number => ((a * 31 + b) * 31 + c) & 0xffff

export class Registry {
  private seen = new Map<string, string>()
  private labels = new Set<string>()
  private forms = new Map<string, Item>()
  // Registered values bucketed by the first three characters, longer ones first in each bucket; invalidated on a new registration and rebuilt on the next lookup
  private slots: Map<number, Item[]> | undefined
  private used = new Uint8Array(65536)

  get size(): number {
    return this.seen.size
  }

  // Register an original value, along with its common encoded variants (JSON escape, URL encoding, form encoding, Base64 and the form embedded in Base64, hex, reversed),
  // so that it is still recognized when printed in a different form
  add(value: string, label: string, variants = true): boolean {
    if (value.length < 6 || this.seen.has(value)) return false
    this.seen.set(value, label)
    this.labels.add(label)
    // the original value always counts: if it was previously only an encoded variant of another value, it is now registered on its own
    this.forms.set(value, { value, label, origin: value })
    if (variants && value.length <= 512) {
      const hex = [...new TextEncoder().encode(value)].map(b => b.toString(16).padStart(2, '0')).join('')
      const url = encodeURIComponent(value)
      const forms = [
        JSON.stringify(value).slice(1, -1), url, url.replace(/%20/g, '+'), toBase64(value), ...base64Fragments(value),
        hex, hex.toUpperCase(), [...value].reverse().join(''),
      ]
      for (const form of forms) {
        if (form.length >= 6 && !this.forms.has(form)) this.forms.set(form, { value: form, label, origin: value })
      }
    }
    this.slots = undefined
    return true
  }

  // Whether any registered value has this name (used to recognize the "registered value name" it masked itself)
  hasLabel(label: string): boolean {
    return this.labels.has(label)
  }

  labelOf(value: string): string | undefined {
    return this.seen.get(value)
  }

  private build(): Map<number, Item[]> {
    const slots = new Map<number, Item[]>()
    this.used.fill(0)
    for (const item of [...this.forms.values()].sort((a, b) => b.value.length - a.value.length)) {
      const k = slot(item.value.charCodeAt(0), item.value.charCodeAt(1), item.value.charCodeAt(2))
      this.used[k] = 1
      const list = slots.get(k)
      if (list === undefined) slots.set(k, [item])
      else list.push(item)
    }
    this.slots = slots
    return slots
  }

  // Positions of all registered values in the text; value is the original value (encoded variants also return the original, so the fingerprints agree)
  find(text: string): Known[] {
    const out: Known[] = []
    if (text.length < 6 || this.forms.size === 0) return out
    const slots = this.slots ?? this.build()
    const used = this.used
    // when the same value repeats back to back, report it once per run (do not report overlapping ones)
    let busy: Map<Item, number> | undefined
    const last = text.length - 6
    let b = text.charCodeAt(0)
    let c = text.charCodeAt(1)
    for (let i = 0; i <= last; i += 1) {
      const a = b
      b = c
      c = text.charCodeAt(i + 2)
      if (used[slot(a, b, c)] === 0) continue
      for (const item of slots.get(slot(a, b, c))!) {
        if (!text.startsWith(item.value, i)) continue
        if (busy !== undefined && (busy.get(item) ?? 0) > i) continue
        out.push({ start: i, end: i + item.value.length, label: item.label, value: item.origin })
        busy ??= new Map()
        busy.set(item, i + item.value.length)
      }
    }
    return out
  }
}
