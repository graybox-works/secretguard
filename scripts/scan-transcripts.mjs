#!/usr/bin/env node
// False-positive statistics: runs the rules over the tool results and the user-typed text in every transcript (*.jsonl, including subdirectories) under a directory, and counts how many places would be masked, of which types, and how long it takes.
// User-typed text is counted separately (it goes through prompt.submit: what is recognized gets stored and replaced with a placeholder, so a false positive hurts most there).
// Only the rules and card numbers are used (no secret files are read). The output has only counts, types and positions; no value is ever written.
// Usage: node --import <this dir>/ts-resolve.mjs scan-transcripts.mjs <transcript directory> <detail output.jsonl>
import { createHash, randomBytes } from 'node:crypto'
import { createReadStream, createWriteStream, readFileSync, readdirSync, statSync } from 'node:fs'
import { dirname, join, relative } from 'node:path'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'

import { findAll } from '../src/detect'
import { Registry } from '../src/registry'
import { loadRules } from '../src/rules'

const [dir, outFile] = process.argv.slice(2)
if (!dir || !outFile) {
  console.error('Usage: scan-transcripts.mjs <transcript directory> <detail output.jsonl>')
  process.exit(64)
}
const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const rule = n => readFileSync(join(root, 'rules', n), 'utf8')
const engine = {
  rules: loadRules(rule('secretguard.toml'), loadRules(rule('gitleaks.toml'))),
  promptRules: loadRules(rule('prompt.toml')),
  registry: new Registry(),
  salt: 'scan',
}
// A value that appears many times counts as one "distinct value": compared by hashing with a one-time random salt; the hashes are never written to disk
const salt = randomBytes(16)
const same = v => createHash('sha256').update(salt).update(v).digest('hex')

const files = []
const walk = d => {
  for (const e of readdirSync(d, { withFileTypes: true })) {
    const p = join(d, e.name)
    if (e.isDirectory()) walk(p)
    else if (e.name.endsWith('.jsonl')) files.push(p)
  }
}
walk(dir)

const out = createWriteStream(outFile)
const byType = new Map()
const byTool = new Map()
const distinct = new Map()
let results = 0
// User-typed text: counted separately
const prompts = { n: 0, chars: 0, hits: 0, withHit: 0, byType: new Map(), distinct: new Set() }
let chars = 0
let hits = 0
let scanMs = 0
let badLines = 0
let bytes = 0
const t0 = performance.now()
// Context for a person to judge whether it is a false positive: mask the whole text first, then cut; long strings are all blurred to ▒, so no value can appear in it
const shape = v => `${v.length} chars, contains${/[a-z]/.test(v) ? ' lowercase' : ''}${/[A-Z]/.test(v) ? ' uppercase' : ''}${/\d/.test(v) ? ' digits' : ''}${/[^A-Za-z0-9]/.test(v) ? ' symbols' : ''}`
const blur = s => s.replace(/[A-Za-z0-9+/_=-]{12,}/g, m => `▒${m.length}`).replace(/\s+/g, ' ')

for (const file of files) {
  bytes += statSync(file).size
  const toolOf = new Map()
  let lineNo = 0
  for await (const line of createInterface({ input: createReadStream(file, 'utf8'), crlfDelay: Infinity })) {
    lineNo += 1
    if (!line.includes('"tool_use"') && !line.includes('"tool_result"') && !line.includes('"type":"user"')) continue
    let row
    try {
      row = JSON.parse(line)
    } catch {
      badLines += 1
      continue
    }
    const content = row?.message?.content
    // Text the user typed themselves: not tool results, compact summaries, or things the system injected (command output, notifications and reminders all start with an angle-bracket tag)
    if (row?.type === 'user' && row.isMeta !== true && row.isCompactSummary !== true && row.isSidechain !== true) {
      const typed = typeof content === 'string'
        ? content
        : Array.isArray(content) && !content.some(b => b?.type === 'tool_result') ? content.filter(b => b?.type === 'text').map(b => b.text).join('\n') : ''
      if (typed.length >= 6 && !/^\s*</.test(typed) && !/^\s*secret-ok:/i.test(typed)) {
        prompts.n += 1
        prompts.chars += typed.length
        const found = findAll(engine, typed, { isPrompt: true })
        if (found.length > 0) prompts.withHit += 1
        let masked = typed
        for (const f of [...found].sort((a, b) => b.start - a.start)) masked = `${masked.slice(0, f.start)}\u0001${masked.slice(f.end)}`
        const marks = []
        for (let i = masked.indexOf('\u0001'); i >= 0; i = masked.indexOf('\u0001', i + 1)) marks.push(i)
        found.forEach((f, i) => {
          prompts.hits += 1
          prompts.byType.set(f.type, (prompts.byType.get(f.type) ?? 0) + 1)
          prompts.distinct.add(`${f.type}\u0000${same(f.value)}`)
          const at = marks[i] ?? 0
          const ctx = `${blur(masked.slice(Math.max(0, at - 48), at).replace(/\u0001/g, '█'))}█${blur(masked.slice(at + 1, at + 17).replace(/\u0001/g, '█'))}`
          out.write(`${JSON.stringify({ file: relative(dir, file).replace(/\\/g, '/'), line: lineNo, tool: 'user prompt', type: f.type, shape: shape(f.value), same: same(f.value).slice(0, 8), ctx, ts: row.timestamp })}\n`)
        })
      }
    }
    if (!Array.isArray(content)) continue
    for (const block of content) {
      if (block?.type === 'tool_use') toolOf.set(block.id, block.name)
      if (block?.type !== 'tool_result') continue
      const text = typeof block.content === 'string'
        ? block.content
        : Array.isArray(block.content) ? block.content.filter(b => b?.type === 'text').map(b => b.text).join('\n') : ''
      if (text.length < 6) continue
      results += 1
      chars += text.length
      const s0 = performance.now()
      const found = findAll(engine, text)
      scanMs += performance.now() - s0
      if (found.length === 0) continue
      const rawTool = toolOf.get(block.tool_use_id) ?? '(unknown)'
      const tool = rawTool.startsWith('mcp__') ? `mcp:${rawTool.split('__')[1]}` : rawTool
      let masked = text
      for (const f of [...found].sort((a, b) => b.start - a.start)) masked = `${masked.slice(0, f.start)}\u0001${masked.slice(f.end)}`
      const marks = []
      for (let i = masked.indexOf('\u0001'); i >= 0; i = masked.indexOf('\u0001', i + 1)) marks.push(i)
      found.forEach((f, i) => {
        hits += 1
        byType.set(f.type, (byType.get(f.type) ?? 0) + 1)
        byTool.set(tool, (byTool.get(tool) ?? 0) + 1)
        const key = `${f.type}\u0000${same(f.value)}`
        distinct.set(key, (distinct.get(key) ?? 0) + 1)
        const at = marks[i] ?? 0
        const ctx = `${blur(masked.slice(Math.max(0, at - 48), at).replace(/\u0001/g, '█'))}█${blur(masked.slice(at + 1, at + 17).replace(/\u0001/g, '█'))}`
        out.write(`${JSON.stringify({ file: relative(dir, file).replace(/\\/g, '/'), line: lineNo, tool, type: f.type, shape: shape(f.value), same: key.split('\u0000')[1].slice(0, 8), ctx })}\n`)
      })
    }
  }
}
await new Promise(r => out.end(r))
const total = performance.now() - t0
const distinctByType = new Map()
for (const k of distinct.keys()) {
  const t = k.split('\u0000')[0]
  distinctByType.set(t, (distinctByType.get(t) ?? 0) + 1)
}
console.log(`Transcripts: ${files.length} files, ${(bytes / 1048576).toFixed(0)} MB; of which ${results} tool results, ${(chars / 1048576).toFixed(1)} MB of text`)
console.log(`${hits} places would be masked, ${distinct.size} distinct values; ${byType.size} types matched`)
console.log(`Time: ${(total / 1000).toFixed(1)} s overall, of which scanning itself ${(scanMs / 1000).toFixed(1)} s (average ${(scanMs / Math.max(1, results)).toFixed(2)} ms per result, ${(scanMs / Math.max(1, chars) * 102400).toFixed(2)} ms per 100KB)${badLines > 0 ? `; ${badLines} lines were not valid JSON and were skipped` : ''}`)
console.log('\nBy type (places / distinct values):')
for (const [t, n] of [...byType].sort((a, b) => b[1] - a[1])) console.log(`  ${String(n).padStart(6)} / ${String(distinctByType.get(t)).padStart(5)}  ${t}`)
console.log('\nBy tool (places):')
for (const [t, n] of [...byTool].sort((a, b) => b[1] - a[1]).slice(0, 15)) console.log(`  ${String(n).padStart(6)}  ${t}`)
console.log(`\nUser-typed text (counted separately, not included in the numbers above): ${prompts.n} messages, ${(prompts.chars / 1048576).toFixed(1)} MB; ${prompts.hits} places recognized as a secret or card number (${prompts.distinct.size} distinct values), in ${prompts.withHit} messages`)
for (const [t, n] of [...prompts.byType].sort((a, b) => b[1] - a[1])) console.log(`  ${String(n).padStart(6)}  ${t}`)
console.log(`\nThe position of every place (file, line, tool, type) is in: ${outFile}`)
