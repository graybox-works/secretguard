// Reading and scanning with gitleaks-format rules. The decision order follows gitleaks (detectRule in detect.go):
// path -> keyword prefilter -> regex -> take the secret group -> entropy -> generic rules must contain a digit -> the rule's own allowlist -> global allowlist.
import { parseToml } from './toml'
import type { TomlTable, TomlValue } from './toml'

export type Allow = {
  isAnd: boolean
  regexes: RegExp[]
  target: 'secret' | 'match' | 'line'
  paths: RegExp[]
  stopwords: string[]
  // applies only to these rules; empty means all rules
  targetRules: string[]
}

export type Rule = {
  id: string
  re: RegExp
  path?: RegExp
  secretGroup: number
  entropy: number
  keywords: string[]
  allows: Allow[]
  // the N of the [\w.-]{0,N}? segment stripped from the start of the rule (see LEAD); 0 if nothing was stripped
  lead: number
}

export type RuleSet = {
  rules: Rule[]
  global: Allow[]
  // rules that could not be loaded: which one and why (doctor reports it; carries no sample text)
  skipped: { id: string; why: string }[]
  // keyword index, built only when needed (see presentKeywords)
  kw?: KeywordIndex
}

type KeywordIndex = { used: Uint8Array; lists: (string[] | undefined)[]; short: string[] }

export type Hit = {
  rule: string
  // the whole match
  start: number
  end: number
  // the secret itself
  secretStart: number
  secretEnd: number
}

const POSIX: Record<string, string> = {
  alnum: 'A-Za-z0-9', alpha: 'A-Za-z', ascii: '\\x00-\\x7f', blank: ' \\t', cntrl: '\\x00-\\x1f\\x7f', digit: '0-9',
  graph: '\\x21-\\x7e', lower: 'a-z', print: '\\x20-\\x7e', punct: '!-\\/:-@\\[-`{-~', space: '\\s', upper: 'A-Z',
  word: '\\w', xdigit: '0-9A-Fa-f',
}

// Go (RE2) regex -> JS regex source. Only a few differences:
//   a flag such as (?i) without a colon lasts until the end of the enclosing group -> rewrite as (?i: … ); (?P<name> -> (?<name>; \z, \A;
//   a ] right after the opening bracket is a literal (Go's [^]]); POSIX classes such as [[:alpha:]].
// Anything JS cannot express ((?U), \p{…}, \C) is an error right away: that rule is not loaded and doctor reports it.
export function goToJs(src: string): string {
  let out = ''
  let i = 0
  // how many ")" to add when each group ends (how many colon-less flags appeared in this group)
  const pending: number[] = [0]
  while (i < src.length) {
    const c = src[i]!
    if (c === '\\') {
      const n = src[i + 1]
      if (n === undefined) throw new Error('末尾多了一个反斜杠')
      if (n === 'z') out += '(?![\\s\\S])'
      else if (n === 'A') out += '(?<![\\s\\S])'
      else if (n === 'Q') {
        const end = src.indexOf('\\E', i + 2)
        const lit = src.slice(i + 2, end < 0 ? src.length : end)
        out += lit.replace(/[\\^$.*+?()[\]{}|/-]/g, '\\$&')
        i = end < 0 ? src.length : end + 2
        continue
      } else if (n === 'p' || n === 'P' || n === 'C') throw new Error(`用了 JS 没有的写法 \\${n}`)
      else out += c + n
      i += 2
      continue
    }
    if (c === '[') {
      let j = i + 1
      let cls = '['
      if (src[j] === '^') {
        cls += '^'
        j += 1
      }
      if (src[j] === ']') {
        cls += '\\]'
        j += 1
      }
      for (;;) {
        const d = src[j]
        if (d === undefined) throw new Error('方括号没有收尾')
        if (d === ']') break
        if (d === '\\') {
          const n = src[j + 1]
          if (n === undefined) throw new Error('末尾多了一个反斜杠')
          if (n === 'p' || n === 'P') throw new Error(`用了 JS 没有的写法 \\${n}`)
          cls += d + n
          j += 2
        } else if (d === '[' && src[j + 1] === ':') {
          const end = src.indexOf(':]', j + 2)
          const name = end < 0 ? '' : src.slice(j + 2, end)
          const neg = name.startsWith('^')
          const body = POSIX[neg ? name.slice(1) : name]
          if (body === undefined || neg) throw new Error(`不认识的字符类 [:${name}:]`)
          cls += body
          j = end + 2
        } else if (d === '[') {
          cls += '\\['
          j += 1
        } else {
          cls += d
          j += 1
        }
      }
      out += cls + ']'
      i = j + 1
      continue
    }
    if (c === '(') {
      if (src[i + 1] === '?') {
        const m = /^\(\?([a-zA-Z]*)(?:-([a-zA-Z]+))?([:)])/.exec(src.slice(i, i + 16))
        if (m && (m[1] !== '' || m[2] !== undefined)) {
          const flags = `${m[1] ?? ''}${m[2] === undefined ? '' : `-${m[2]}`}`
          if (!/^[ims]*(-[ims]+)?$/.test(flags)) throw new Error(`用了 JS 没有的开关 (?${flags})`)
          out += `(?${flags}:`
          if (m[3] === ')') pending[pending.length - 1]! += 1
          else pending.push(0)
          i += m[0].length
          continue
        }
        if (src.startsWith('(?P<', i)) {
          out += '(?<'
          pending.push(0)
          i += 4
          continue
        }
      }
      out += '('
      pending.push(0)
      i += 1
      continue
    }
    if (c === ')') {
      const extra = pending.pop()
      if (extra === undefined || pending.length === 0) throw new Error('括号对不上')
      out += ')'.repeat(extra + 1)
      i += 1
      continue
    }
    out += c
    i += 1
  }
  if (pending.length !== 1) throw new Error('括号对不上')
  return out + ')'.repeat(pending[0]!)
}

const compile = (src: string, flags: string): RegExp => new RegExp(goToJs(src), flags)

const strings = (v: TomlValue | undefined): string[] =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []

function allowOf(t: TomlTable): Allow {
  const target = t.regexTarget === 'match' || t.regexTarget === 'line' ? t.regexTarget : 'secret'
  return {
    isAnd: typeof t.condition === 'string' && t.condition.toUpperCase() === 'AND',
    regexes: strings(t.regexes).map(s => compile(s, '')),
    target,
    paths: strings(t.paths).map(s => compile(s, '')),
    stopwords: strings(t.stopwords).map(s => s.toLowerCase()),
    targetRules: strings(t.targetRules),
  }
}

const tables = (v: TomlValue | undefined): TomlTable[] =>
  Array.isArray(v)
    ? v.filter((x): x is TomlTable => typeof x === 'object' && !Array.isArray(x))
    : v !== undefined && typeof v === 'object'
      ? [v as TomlTable]
      : []

// Most gitleaks rules require the secret to be followed by a quote, whitespace, a semicolon or end of line: fine for scanning source files, but in command output, URLs and JSON the secret is often followed by
// & , ) ] } < and the like (…?key=value&v=3). The rule files stay untouched; the ending is relaxed when they are loaded.
const TAIL = String.raw`(?:[\x60'"\s;]|\\[nr]|$)`
const TAIL_WIDE = String.raw`(?:[\x60'"\s;&,)\]}<>#?|]|\\[nr]|$)`
const widenTail = (src: string): string => (src.endsWith(TAIL) ? src.slice(0, -TAIL.length) + TAIL_WIDE : src)

// A large batch of gitleaks rules start with [\w.-]{0,50}? (counting the run of identifier characters in front of the keyword as part of the match). Run literally, every position in the text
// is tried up to 50 steps ahead, which is the slowest part of the rules. It only decides "where the match starts" and does not affect where the match ends or which part is the secret:
// so search without it first, and after a match is found, add back up to N [\w.-] to the left of the match start (not crossing the end of the previous match); the result is identical to running it literally.
// Not done when the rule has a top-level "|" (that part would then cover only the first branch).
const LEAD = /^((?:\(\?i\))?)\[\\w\.-\]\{0,(\d+)\}\?/

function hasTopLevelOr(src: string): boolean {
  let depth = 0
  let inClass = false
  for (let i = 0; i < src.length; i += 1) {
    const c = src[i]
    if (c === '\\') i += 1
    else if (inClass) inClass = c !== ']'
    else if (c === '[') inClass = true
    else if (c === '(') depth += 1
    else if (c === ')') depth -= 1
    else if (c === '|' && depth === 0) return true
  }
  return false
}

const isLeadChar = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 46 || c === 45

const slot3 = (a: number, b: number, c: number): number => ((a * 31 + b) * 31 + c) & 0xffff

// Which keywords appear in the text: one pass (it used to search once per keyword, three hundred or so passes for three hundred or so keywords).
// Bucket by the first three characters: at each position, check whether this bucket has any keyword, and skip if not. Keywords shorter than three characters (there are few) are searched separately.
function presentKeywords(set: RuleSet, lower: string): Set<string> {
  let ix = set.kw
  if (ix === undefined) {
    ix = { used: new Uint8Array(65536), lists: new Array<string[] | undefined>(65536), short: [] }
    const all = new Set<string>()
    for (const r of set.rules) for (const k of r.keywords) all.add(k)
    for (const k of all) {
      if (k.length < 3) {
        if (k !== '') ix.short.push(k)
        continue
      }
      const s = slot3(k.charCodeAt(0), k.charCodeAt(1), k.charCodeAt(2))
      ix.used[s] = 1
      const list = ix.lists[s]
      if (list === undefined) ix.lists[s] = [k]
      else list.push(k)
    }
    set.kw = ix
  }
  const found = new Set<string>()
  for (const k of ix.short) if (lower.includes(k)) found.add(k)
  const used = ix.used
  const lists = ix.lists
  const last = lower.length - 3
  let b = lower.charCodeAt(0)
  let c = lower.charCodeAt(1)
  for (let i = 0; i <= last; i += 1) {
    const a = b
    b = c
    c = lower.charCodeAt(i + 2)
    if (used[slot3(a, b, c)] === 0) continue
    const list = lists[slot3(a, b, c)]!
    for (let j = 0; j < list.length; j += 1) {
      const k = list[j]!
      if (!found.has(k) && lower.startsWith(k, i)) found.add(k)
    }
  }
  return found
}

// Read one rule file and append it to the existing rule set (a later rule with the same name replaces the earlier one).
// literal: compile the rules literally without stripping the leading segment (used only by the comparison test, to check that both ways give the same result)
export function loadRules(tomlText: string, into?: RuleSet, literal = false): RuleSet {
  const set: RuleSet = into ?? { rules: [], global: [], skipped: [] }
  delete set.kw
  const doc = parseToml(tomlText)
  for (const t of [...tables(doc.allowlist), ...tables(doc.allowlists)]) set.global.push(allowOf(t))
  for (const t of tables(doc.rules)) {
    const id = typeof t.id === 'string' ? t.id : '(没有 id)'
    try {
      if (typeof t.regex !== 'string') {
        // rules that match only on path (reported by file name) are of no use when scanning text
        set.skipped.push({ id, why: '只有 path 没有 regex' })
        continue
      }
      const src = widenTail(t.regex)
      const lead = literal || hasTopLevelOr(src) ? null : LEAD.exec(src)
      const rule: Rule = {
        id,
        re: compile(lead === null ? src : lead[1]! + src.slice(lead[0].length), 'gd'),
        lead: lead === null ? 0 : Number(lead[2]),
        secretGroup: typeof t.secretGroup === 'number' ? t.secretGroup : 0,
        entropy: typeof t.entropy === 'number' ? t.entropy : 0,
        keywords: strings(t.keywords).map(s => s.toLowerCase()),
        allows: [...tables(t.allowlist), ...tables(t.allowlists)].map(allowOf),
      }
      if (typeof t.path === 'string') rule.path = compile(t.path, '')
      const at = set.rules.findIndex(r => r.id === id)
      if (at >= 0) set.rules[at] = rule
      else set.rules.push(rule)
    } catch (e) {
      set.skipped.push({ id, why: (e as Error).message })
    }
  }
  return set
}

// What a "name: value" rule captured is really an identifier made of words (auth followed by allowWithLimit2, user_authorization_2fa and the like):
// it can be seen to be several words joined (separated by camel case or underscores, at least two words), each word is pronounceable (has a vowel, no run of five consonants), with at most three digits.
// Machine-generated secrets do not look like this: random mixed case, many digits, a long run with no word breaks. A long all-caps run does not count as words (a TOTP seed is all caps).
// Passwords are an exception: a human-chosen password is just words plus digits, so ones preceded by password / pwd do not take this path (see scanRules).
export function wordyIdentifier(s: string): boolean {
  if (!/^[A-Za-z][A-Za-z0-9_-]*$/.test(s)) return false
  if (s.replace(/\D/g, '').length > 3) return false
  const segs = s.match(/[A-Z]?[a-z]+|[A-Z]+(?![a-z])/g) ?? []
  if (segs.length < 2) return false
  let short = 0
  for (const seg of segs) {
    if (seg.length <= 2) short += 1
    else if (/^[A-Z]+$/.test(seg)) {
      if (seg.length > 5) return false
    } else if (!/[aeiouy]/i.test(seg) || /[^aeiouy]{5}/i.test(seg)) return false
  }
  return short <= 1 || short * 3 <= segs.length
}

// Which rules the one above is used on: the generic gitleaks rules, and named-secret / named-key in conversation
const WORDY_RULES = /^(?:generic|named-)/

export function entropy(s: string): number {
  if (s === '') return 0
  const count = new Map<string, number>()
  for (const ch of s) count.set(ch, (count.get(ch) ?? 0) + 1)
  let h = 0
  const n = [...s].length
  for (const c of count.values()) {
    const p = c / n
    h -= p * Math.log2(p)
  }
  return h
}

const lineOf = (text: string, start: number, end: number): string => {
  const from = text.lastIndexOf('\n', start - 1) + 1
  const to = text.indexOf('\n', end)
  return text.slice(from, to < 0 ? text.length : to)
}

function allowed(a: Allow, text: string, hit: Hit, path: string | undefined): boolean {
  const checks: boolean[] = []
  if (a.regexes.length > 0) {
    const target =
      a.target === 'match'
        ? text.slice(hit.start, hit.end)
        : a.target === 'line'
          ? lineOf(text, hit.start, hit.end)
          : text.slice(hit.secretStart, hit.secretEnd)
    checks.push(a.regexes.some(re => re.test(target)))
  }
  if (a.paths.length > 0) checks.push(path !== undefined && a.paths.some(re => re.test(path)))
  if (a.stopwords.length > 0) {
    const secret = text.slice(hit.secretStart, hit.secretEnd).toLowerCase()
    checks.push(a.stopwords.some(w => secret.includes(w)))
  }
  if (checks.length === 0) return false
  return a.isAnd ? checks.every(Boolean) : checks.some(Boolean)
}

// Paths in the global allowlist are asked about separately: the whole file is not scanned (lock files, images, node_modules and the like)
export const pathSkipped = (set: RuleSet, path: string): boolean =>
  set.global.some(a => a.targetRules.length === 0 && !a.isAnd && a.paths.some(re => re.test(path)))

// Scan a piece of text. Path-based rules and allowlists apply only when path is given (present when reading files or scanning a commit; absent for chat and command output).
export function scanRules(set: RuleSet, text: string, path?: string): Hit[] {
  const hits: Hit[] = []
  if (text === '') return hits
  if (path !== undefined && pathSkipped(set, path)) return hits
  const present = presentKeywords(set, text.toLowerCase())
  for (const rule of set.rules) {
    if (rule.path !== undefined && (path === undefined || !rule.path.test(path))) continue
    if (rule.keywords.length > 0 && !rule.keywords.some(k => present.has(k))) continue
    rule.re.lastIndex = 0
    let prevEnd = 0
    for (;;) {
      const floor = prevEnd
      const m = rule.re.exec(text)
      if (m === null) break
      prevEnd = rule.re.lastIndex
      if (m[0] === '') {
        rule.re.lastIndex += 1
        continue
      }
      const idx = m.indices
      if (idx === undefined) continue
      let span = idx[0]
      if (rule.secretGroup !== 0) {
        span = idx[rule.secretGroup]
        if (span === undefined) continue
      } else {
        for (let g = 1; g < idx.length; g += 1) {
          const s = idx[g]
          if (s !== undefined && s[1] > s[0]) {
            span = s
            break
          }
        }
      }
      if (span === undefined || span[1] <= span[0]) continue
      let start = m.index
      if (rule.lead > 0) {
        // add back the stripped leading segment: up to lead [\w.-] to the left, not crossing the end of the previous match
        const stop = Math.max(floor, start - rule.lead)
        while (start > stop && isLeadChar(text.charCodeAt(start - 1))) start -= 1
      }
      const hit: Hit = { rule: rule.id, start, end: m.index + m[0].length, secretStart: span[0], secretEnd: span[1] }
      const secret = text.slice(hit.secretStart, hit.secretEnd)
      if (rule.entropy !== 0) {
        if (entropy(secret) <= rule.entropy) continue
        if (rule.id.startsWith('generic') && !/\d/.test(secret)) continue
      }
      if (WORDY_RULES.test(rule.id) && wordyIdentifier(secret) && !/passw|pwd/i.test(text.slice(hit.start, hit.end))) continue
      if (rule.allows.some(a => allowed(a, text, hit, path))) continue
      if (set.global.some(a => (a.targetRules.length === 0 || a.targetRules.includes(rule.id)) && allowed(a, text, hit, path))) continue
      hits.push(hit)
    }
  }
  return hits
}
