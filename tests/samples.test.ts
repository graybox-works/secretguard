// Sample check: prints the number missed and the number of false positives, then runs every sample through every entry point and checks that no original value appears anywhere in what the plugin hands out.
import { expect, test } from 'claude-code/testing'

import { findAll, maskText } from '../src/detect'

import { KNOWN, MUST, MUST_NOT, engine } from './samples'
import { ROOT, world } from './world'

// The engine has console but the type declarations do not: the counts are printed through it
declare const console: { log: (line: string) => void }

test('Samples that must be blocked: none is missed', () => {
  const eng = engine(KNOWN)
  const missed: string[] = []
  for (const s of MUST) {
    const opts = { isPrompt: s.where === 'prompt', ...(s.path === undefined ? {} : { path: s.path }) }
    const out = maskText(eng, s.text, opts)
    if (out.text.includes(s.secret) || out.findings.length === 0) missed.push(s.name)
  }
  console.log(`Samples that must be blocked: ${MUST.length}, missed: ${missed.length}${missed.length > 0 ? `: ${missed.join(', ')}` : ''}`)
  expect(missed).toEqual([])
})

test('Samples that must not be blocked: no false positives (both the conversation entry point and the tool result entry point pass)', () => {
  const eng = engine(KNOWN)
  const wrong: string[] = []
  for (const s of MUST_NOT) {
    for (const isPrompt of [false, true]) {
      const hits = findAll(eng, s.text, { isPrompt })
      if (hits.length > 0) wrong.push(`${s.name} (${isPrompt ? 'conversation' : 'tool result'}: ${[...new Set(hits.map(h => h.type))].join(', ')})`)
    }
  }
  console.log(`Samples that must not be blocked: ${MUST_NOT.length} x 2 entry points, false positives: ${wrong.length}${wrong.length > 0 ? `: ${wrong.join('; ')}` : ''}`)
  expect(wrong).toEqual([])
})

test('Total check: every sample through every entry point, no original value anywhere in what is handed out', { timeoutMs: 120000 }, async ($, on) => {
  const storeLines = Object.entries(KNOWN).map(([k, v]) => `${k}=${JSON.stringify(v)}`).join('\n')
  let gitPatch = ''
  const w = world(on, {
    files: { [`${ROOT}/.secretguard/secrets.env`]: `${storeLines}\n` },
    env: { SECRETGUARD_TRACE: `${ROOT}/.temp/trace.jsonl` },
    git: args => {
      if (args[0] === 'diff' && args.includes('--cached')) return { out: gitPatch }
      if (args[0] === 'rev-list') return { out: 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\n' }
      if (args[0] === 'show') return { out: `commit:a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\n\n${gitPatch}` }
      return undefined
    },
  })
  // Everything handed out is collected here: messages and extra notes sent to the model, tool results, refusal reasons, lines written to the transcript, UI messages
  const out: string[] = []
  let toolAnswer: unknown = {}
  on('prompt.submit', (_, e) => {
    out.push(e.text, ...(e.context ?? []))
    return { text: e.text }
  })
  on('command.run', (_, e) => {
    out.push(e.args)
    return { text: 'ok' }
  })
  on('tool.run', () => toolAnswer as never)
  on('session.append', (_, e, next) => {
    out.push(JSON.stringify(e.message))
    return next(e)
  })
  const keep = (v: unknown): void => {
    out.push(JSON.stringify(v))
  }
  const asPatch = (file: string, text: string): string => {
    const lines = text.split('\n')
    return `diff --git a/${file} b/${file}\n--- a/${file}\n+++ b/${file}\n@@ -1,0 +1,${lines.length} @@\n${lines.map(l => `+${l}`).join('\n')}\n`
  }

  let entries = 0
  // A short spoken password is recognized only when the user said it themselves: go through the conversation entry point first (stored and registered), after which the other entry points recognize it by its registered value
  const ordered = [...MUST.filter(s => s.where === 'prompt'), ...MUST.filter(s => s.where !== 'prompt')]
  for (const s of ordered) {
    const file = s.path ?? 'src/notes.txt'
    keep(await $.prompt.submit({ wait: false, origin: { kind: 'composer' }, text: s.text }))
    keep(await $.prompt.submit({ wait: false, origin: { kind: 'peer' }, isMeta: true, text: s.text } as never))
    keep(await $.command.run({ command: 'note', args: s.text, origin: 'user', presentation: 'inline' } as never))
    toolAnswer = { result: { stdout: s.text, stderr: `warn: ${s.text}`, interrupted: false } }
    keep(await $.tool.run({ tool: 'Bash', command: 'make run', tool_use_id: 't' }))
    toolAnswer = { isError: true, result: undefined, text: `Exit code 1\n${s.text}` }
    keep(await $.tool.run({ tool: 'Bash', command: 'make run', tool_use_id: 't' }))
    toolAnswer = { result: { type: 'text', file: { filePath: `${ROOT}/${file}`, content: s.text, numLines: 1, startLine: 1, totalLines: 1 } } }
    keep(await $.tool.run({ tool: 'Read', file_path: `${ROOT}/${file}`, tool_use_id: 't' }))
    toolAnswer = { result: { mode: 'content', content: s.text, numFiles: 1, filenames: [file] } }
    keep(await $.tool.run({ tool: 'Grep', pattern: 'x', tool_use_id: 't' } as never))
    toolAnswer = { result: [{ type: 'text', text: s.text }], text: s.text }
    keep(await $.tool.run({ tool: 'mcp__mysql__mysql_query', sql: 'select 1', tool_use_id: 't' } as never))
    await $.session.append({ origin: 'engine', uuid: 'u', door: 'attachment', message: { type: 'user', role: 'user', content: [{ type: 'text', text: s.text }] } } as never)
    await $.session.append({ origin: 'engine', uuid: 'u', door: 'tool-result', message: { type: 'user', role: 'user', content: [{ type: 'tool_result', tool_use_id: 'x', content: [{ type: 'text', text: s.text }] }] } } as never)
    gitPatch = asPatch(file, s.text)
    toolAnswer = { result: { stdout: '', stderr: '', interrupted: false } }
    const commit = await $.tool.run({ tool: 'Bash', command: 'git commit -m x', tool_use_id: 't' })
    const push = await $.tool.run({ tool: 'Bash', command: 'git push', tool_use_id: 't' })
    keep([commit, push])
    // A secret in what is being committed or pushed: both must be refused
    expect(commit.deny ?? `commit not refused: ${s.name}`).toContain(`${file}:`)
    expect(push.deny ?? `push not refused: ${s.name}`).toContain(`${file}:`)
    entries += 12
  }
  keep(await $.command.run({ command: 'secretguard', args: 'doctor', origin: 'user', presentation: 'inline' } as never))

  const all = [...out, ...w.said, w.written()].join('\n')
  const leaked = MUST.filter(s => all.includes(s.secret)).map(s => s.name)
  console.log(`Total check: ${MUST.length} samples x 12 entry points = ${entries} runs, ${all.length} characters of output received, samples whose original value appears in the output: ${leaked.length}${leaked.length > 0 ? `: ${leaked.join(', ')}` : ''}`)
  expect(leaked).toEqual([])
  // The value should appear only in the one file that stores secrets
  expect(w.read(`${ROOT}/.temp/trace.jsonl`) ?? '').toContain('"ms"')
})
