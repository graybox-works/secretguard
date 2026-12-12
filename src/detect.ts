// Merge the hits of the three recognition paths (whole-value match of registered values, rules, card numbers), mask, and name. All pure functions: text in, text out, no file access.
import { scanCards } from './card'
import { Registry, isSecretName } from './registry'
import { entropy, scanRules } from './rules'
import type { RuleSet } from './rules'
import { fingerprint } from './sha256'

export type Finding = {
  start: number
  end: number
  kind: 'known' | 'rule' | 'card'
  // Type shown to people and the model: rule name, "registered value name", or "card number"
  type: string
  value: string
  // Range of the whole match when a rule hits (naming needs the words before the secret)
  matchStart: number
}

export type Engine = {
  rules: RuleSet
  // Rules used only on text the user typed (conversation, command arguments): colloquial phrases like "the password is xxx" would cause false masking on code and command output
  promptRules: RuleSet
  registry: Registry
  salt: string
  // Placeholder names usable now (a name inside {{secret:name}} only counts as a real placeholder if it is one of these)
  names?: { has(name: string): boolean }
}

// rulesOff: this file is in the allowlist (test data, .example); rules and card numbers are ignored, only registered values are recognized
export type ScanOpts = { path?: string; isPrompt?: boolean; rulesOff?: boolean }

export const PLACEHOLDER_RE = /\{\{secret:([A-Za-z_][A-Za-z0-9_.-]*)\}\}/g
// Do not recognize again what is already masked or already a placeholder. Only recognize forms we would actually write: a placeholder name must be an existing name,
// and a mask type must be a real rule name or "registered value + existing name". Wrapping a real secret in the mask format (a real value where the type goes, then six hex digits) does not fool it.
const PROTECTED_RE = /\{\{secret:([A-Za-z_][A-Za-z0-9_.-]*)\}\}|\[密钥: ([^\]\n]{1,120}), [0-9a-f]{6}\]|\[卡号: 尾号 \d{4}\]/g

const protectedSpans = (engine: Engine, text: string): [number, number][] => {
  const spans: [number, number][] = []
  if (!text.includes('{{secret:') && !text.includes('[密钥: ') && !text.includes('[卡号: ')) return spans
  PROTECTED_RE.lastIndex = 0
  for (;;) {
    const m = PROTECTED_RE.exec(text)
    if (m === null) break
    const name = m[1]
    const type = m[2]
    const ours =
      name !== undefined
        ? engine.names?.has(name) === true
        : type === undefined
          ? true
          : type.startsWith('登记值 ')
            ? engine.registry.hasLabel(type.slice(4))
            : engine.rules.rules.some(r => r.id === type) || engine.promptRules.rules.some(r => r.id === type)
    if (ours) spans.push([m.index, m.index + m[0].length])
  }
  return spans
}

const rank = { known: 0, card: 1, rule: 2 } as const

export function findAll(engine: Engine, text: string, opts: ScanOpts = {}): Finding[] {
  if (text.length < 6) return []
  const found: Finding[] = []
  for (const k of engine.registry.find(text)) {
    found.push({ start: k.start, end: k.end, kind: 'known', type: `登记值 ${k.label}`, value: k.value, matchStart: k.start })
  }
  const sets = opts.rulesOff === true ? [] : opts.isPrompt === true ? [engine.rules, engine.promptRules] : [engine.rules]
  for (const c of opts.rulesOff === true ? [] : scanCards(text)) {
    found.push({ start: c.start, end: c.end, kind: 'card', type: '卡号', value: c.digits, matchStart: c.start })
  }
  for (const set of sets) {
    for (const h of scanRules(set, text, opts.path)) {
      found.push({
        start: h.secretStart, end: h.secretEnd, kind: 'rule', type: h.rule,
        value: text.slice(h.secretStart, h.secretEnd), matchStart: h.start,
      })
    }
  }
  if (found.length === 0) return found
  // Registered values are masked everywhere; hits from rules and card numbers that fall inside our own mask format do not count
  const guard = protectedSpans(engine, text)
  const free = guard.length === 0 ? found : found.filter(f => f.kind === 'known' || !guard.some(([s, e]) => f.start < e && f.end > s))
  // Keep only one of the overlapping ones: registered value > card number > rule; among the same level, specific rules before generic, then the longer first
  free.sort((a, b) =>
    rank[a.kind] - rank[b.kind] ||
    Number(a.type.startsWith('generic')) - Number(b.type.startsWith('generic')) ||
    (b.end - b.start) - (a.end - a.start) ||
    a.start - b.start)
  const kept: Finding[] = []
  for (const f of free) {
    if (!kept.some(k => f.start < k.end && f.end > k.start)) kept.push(f)
  }
  return kept.sort((a, b) => a.start - b.start)
}

export const maskOf = (engine: Engine, f: Finding): string =>
  f.kind === 'card'
    ? `[卡号: 尾号 ${f.value.slice(-4)}]`
    : `[密钥: ${f.type}, ${fingerprint(engine.salt, f.value)}]`

// Replace the values in the text by hit; `with` gives the replacement text for each hit
export function replaceAll(text: string, findings: Finding[], withText: (f: Finding) => string): string {
  if (findings.length === 0) return text
  let out = ''
  let at = 0
  for (const f of findings) {
    out += text.slice(at, f.start) + withText(f)
    at = f.end
  }
  return out + text.slice(at)
}

// UTF-16 text read as bytes (what the Windows shell's > redirect writes; git and cat hand it over raw) carries a NUL next to every character, so no rule and no registered value matches it.
// Four character-plus-NUL pairs in a row: treat the text as UTF-16 and drop the NULs. Returns undefined when the text is not like that.
const WIDE_RE = /(?:[\x20-\x7e]\u0000){4}/
export const unwide = (text: string): string | undefined =>
  text.includes('\u0000') && WIDE_RE.test(text) ? text.replace(/\u0000/g, '') : undefined

export function maskText(engine: Engine, text: string, opts: ScanOpts = {}): { text: string; findings: Finding[] } {
  const plain = unwide(text) ?? text
  const findings = findAll(engine, plain, opts)
  return { text: replaceAll(plain, findings, f => maskOf(engine, f)), findings }
}

// Deep mask: every string leaf in objects and arrays is processed; base64 fields such as images and PDFs are left alone. If nothing changed, return the same object as is.
export function maskDeep<T>(engine: Engine, value: T, opts: ScanOpts, count: { n: number; types: string[] }, depth = 0): T {
  // Nested so deep it does not look like a normal result: do not scan it hard (it would blow the stack), report an error directly, and let the caller handle it as "refuse on error"
  if (depth > 200) throw new Error('结果嵌套太深，扫不了')
  if (typeof value === 'string') {
    const r = maskText(engine, value, opts)
    if (r.findings.length === 0) return value
    count.n += r.findings.length
    for (const f of r.findings) count.types.push(f.type)
    return r.text as unknown as T
  }
  if (Array.isArray(value)) {
    let changed = false
    const next = value.map(v => {
      const m = maskDeep(engine, v as unknown, opts, count, depth + 1)
      if (m !== v) changed = true
      return m
    })
    return changed ? (next as unknown as T) : value
  }
  if (value !== null && typeof value === 'object') {
    const obj = value as Record<string, unknown>
    const isMedia = typeof obj.type === 'string' && /^(image|pdf|document|audio|video)/.test(obj.type)
    let changed = false
    const next: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(obj)) {
      if ((k === 'base64' || (k === 'data' && isMedia)) && typeof v === 'string') {
        next[k] = v
        continue
      }
      const m = maskDeep(engine, v, opts, count, depth + 1)
      if (m !== v) changed = true
      next[k] = m
    }
    return changed ? (next as T) : value
  }
  return value
}

// ---- Naming ----

const RULE_NAMES: [RegExp, string][] = [
  [/^generic|^named-|^cn-named|^env-style/, ''],
  [/private-key/, 'PRIVATE_KEY'],
  [/^jwt/, 'JWT'],
]

// Environment (test, production) goes first, followed by what the thing is: "production server password" -> PROD_SERVER_PASSWORD
const CN_WORDS: [RegExp, string][] = [
  [/测试/, 'TEST'], [/生产|线上|正式/, 'PROD'],
  [/数据库|库的/, 'DB'], [/服务器|主机|机器/, 'SERVER'], [/后台|管理/, 'ADMIN'], [/邮箱|邮件/, 'MAIL'],
  [/支付/, 'PAY'], [/钱包/, 'WALLET'], [/登录|登陆/, 'LOGIN'], [/接口/, 'API'],
]
const CN_KIND: [RegExp, string][] = [
  [/密码|口令|passw(?:or)?d/i, 'PASSWORD'], [/令牌|token/i, 'TOKEN'], [/密钥|秘钥|私钥|\bkey\b/i, 'KEY'], [/验证码/, 'CODE'],
]

const clean = (s: string): string =>
  s.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[^A-Za-z0-9]+/g, '_').replace(/^_+|_+$/g, '').toUpperCase().slice(0, 48)

// Name a secret from its context: first the "name = " right before it, then the rule name, then the Chinese wording before it; if none, call it SECRET.
// The name must be recognizable as a secret at a glance (with a word like KEY / TOKEN / PASSWORD / SECRET); if it does not look like one, append _SECRET.
export function nameFor(text: string, f: Finding): string {
  const before = text.slice(Math.max(0, f.start - 80), f.start)
  let base = ''
  const assign = /([A-Za-z_][A-Za-z0-9_.-]{1,48})["'`]?\s*(?:=|:|=>|：)\s*["'`]?(?:Bearer\s+|Basic\s+)?$/i.exec(before)
  const fixed = f.type === 'url-credentials' ? `${clean(/([a-zA-Z][a-zA-Z0-9+.-]*):\/\/[^\s/]*$/.exec(before)?.[1] ?? 'URL')}_PASSWORD` : f.type === 'bearer-token' ? 'BEARER_TOKEN' : f.type === 'netrc-password' ? 'NETRC_PASSWORD' : ''
  if (fixed !== '') base = fixed
  else if (assign && !/^(https?|ftp|ssh|is|as|to|the)$/i.test(assign[1]!)) base = clean(assign[1]!)
  if (base === '') {
    const byRule = RULE_NAMES.find(([re]) => re.test(f.type))
    base = byRule ? byRule[1] : clean(f.type)
  }
  if (base === '') {
    const what = CN_WORDS.filter(([re]) => re.test(before)).map(([, w]) => w).slice(0, 2).join('_')
    const kind = CN_KIND.find(([re]) => re.test(before.slice(-24)))?.[1] ?? ''
    const en = /\b([A-Za-z][A-Za-z0-9]{1,24})\s*(?:的|\s)\s*(?:key|token|密码|口令|令牌|密钥|秘钥|password|secret)\s*(?:是|为|is|:|：|=)?\s*["'`]?$/i.exec(before)?.[1]
    base = [en !== undefined && !/^(the|my|our|this|that|is|a|an|of)$/i.test(en) ? clean(en) : what, kind].filter(Boolean).join('_')
  }
  if (base === '' || /^\d/.test(base)) base = `SECRET${base === '' ? '' : `_${base}`}`
  if (!isSecretName(base)) base += '_SECRET'
  return base
}

// If the name is taken by another value, add a sequence number
export function freeName(base: string, taken: (name: string) => boolean): string {
  if (!taken(base)) return base
  for (let i = 2; ; i += 1) {
    if (!taken(`${base}_${i}`)) return `${base}_${i}`
  }
}

// ---- Looks like a random string: warn only, do not mask ----

const TOKEN_RE = /(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_=-]{24,200}(?![A-Za-z0-9+/_=-])/g

export function randomLooking(engine: Engine, text: string, skip: Finding[]): number {
  let n = 0
  const guard = protectedSpans(engine, text)
  TOKEN_RE.lastIndex = 0
  for (;;) {
    const m = TOKEN_RE.exec(text)
    if (m === null) break
    const s = m[0]
    const start = m.index
    const end = start + s.length
    if (skip.some(f => start < f.end && end > f.start) || guard.some(([a, b]) => start < b && end > a)) continue
    // Commit ids, hashes, UUIDs (pure hex), image encodings (preceded by base64,), paths and identifiers made of words do not count
    if (/^[0-9a-fA-F-]+$/.test(s) || /base64,$/.test(text.slice(Math.max(0, start - 7), start))) continue
    if (!/[a-z]/.test(s) || !/[A-Z]/.test(s) || !/\d/.test(s)) continue
    if (/[_/-]/.test(s) && s.split(/[_/-]/).every(p => p.length < 12)) continue
    if (entropy(s) < 4.3) continue
    n += 1
  }
  return n
}
