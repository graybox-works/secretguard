#!/usr/bin/env node
// Measures speed: how long each part takes to scan 100KB of ordinary text (built from this project's own source). Each item runs 40 times and the median is taken.
// Usage: node --import <this dir>/ts-resolve.mjs bench.mjs [number of registered values, default 200]
import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { scanCards } from '../src/card'
import { findAll, maskText } from '../src/detect'
import { Registry } from '../src/registry'
import { loadRules, scanRules } from '../src/rules'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const rule = n => readFileSync(join(root, 'rules', n), 'utf8')
const t0 = performance.now()
const rules = loadRules(rule('secretguard.toml'), loadRules(rule('gitleaks.toml')))
const promptRules = loadRules(rule('prompt.toml'))
const loadMs = performance.now() - t0

const count = Number(process.argv[2] ?? 200)
// Fake values with a fixed seed; length and characters look like passwords and tokens in a .env file
let seed = 20261212
const rnd = () => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff)
const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_+/='
const fake = () => Array.from({ length: 12 + Math.floor(rnd() * 36) }, () => ALNUM[Math.floor(rnd() * ALNUM.length)]).join('')
const tr = performance.now()
const registry = new Registry()
for (let i = 0; i < count; i += 1) registry.add(fake(), `KEY_${i}`)
registry.find('warm up so the grid is built first...')
const regMs = performance.now() - tr
const engine = { rules, promptRules, registry, salt: 'bench' }

let text = ''
for (const dir of ['src', 'hooks', 'tests']) {
  for (const f of readdirSync(join(root, dir)).sort()) if (f.endsWith('.ts') && !f.includes('generated')) text += readFileSync(join(root, dir, f), 'utf8')
}
while (text.length < 100 * 1024) text += text
text = text.slice(0, 100 * 1024)

const median = fn => {
  const ms = []
  for (let i = 0; i < 40; i += 1) {
    const t = performance.now()
    fn()
    ms.push(performance.now() - t)
  }
  ms.sort((a, b) => a - b)
  return ms[ms.length >> 1]
}
const row = (what, ms) => console.log(`${what.padEnd(40)}${ms.toFixed(2).padStart(8)} ms`)
console.log(`rules: ${rules.rules.length} (loaded in ${loadMs.toFixed(0)} ms); registered values: ${count} (registered with their variants in ${regMs.toFixed(1)} ms); text: ${(text.length / 1024).toFixed(0)}KB`)
row('registered value matching', median(() => registry.find(text)))
row('rules (gitleaks + extras)', median(() => scanRules(rules, text)))
row('card numbers', median(() => scanCards(text)))
row('all three together (the tool-result path)', median(() => findAll(engine, text)))
row('all three together, then masked', median(() => maskText(engine, text)))
const small = text.slice(0, 2048)
row('2KB small result, all three together', median(() => findAll(engine, small)))
