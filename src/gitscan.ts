// Scan git patch text (as printed by git diff / git log -p): look only at added lines, and report file:line:type. The report does not carry the value.
import { findAll, unwide } from './detect'
import type { Engine } from './detect'
import { pathSkipped } from './rules'

export type Leak = { commit?: string; file: string; line: number; type: string }

type Chunk = { commit?: string; file: string; lines: { no: number; text: string }[] }

// Extract the added lines of each file from the patch (with line numbers in the new file). commitRe recognizes the commit header printed by git log --format=commit:%H.
export function addedLines(patch: string): Chunk[] {
  const chunks: Chunk[] = []
  let commit: string | undefined
  let cur: Chunk | undefined
  let no = 0
  let inHunk = false
  for (const raw of patch.split('\n')) {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw
    if (line.startsWith('commit:')) {
      commit = line.slice(7, 19)
      cur = undefined
      inHunk = false
    } else if (line.startsWith('diff --git ')) {
      cur = undefined
      inHunk = false
    } else if (!inHunk && line.startsWith('+++ ')) {
      const name = line.slice(4).replace(/\t.*$/, '')
      if (name === '/dev/null') cur = undefined
      else {
        // strip the b/ prefix; for a quoted name (file name with special characters), strip the quotes
        const unq = name.startsWith('"') ? name.slice(1, -1).replace(/\\(.)/g, '$1') : name
        cur = { file: unq.replace(/^[a-z]\//, ''), lines: [] }
        if (commit !== undefined) cur.commit = commit
        chunks.push(cur)
      }
    } else if (line.startsWith('@@')) {
      const m = /^@@+ .*?\+(\d+)(?:,\d+)? @@/.exec(line)
      no = m ? Number(m[1]) : 1
      inHunk = true
    } else if (inHunk && cur !== undefined) {
      if (line.startsWith('+')) {
        cur.lines.push({ no, text: line.slice(1) })
        no += 1
      } else if (line.startsWith(' ')) no += 1
      else if (line.startsWith('\\') || line.startsWith('-')) {
        // deleted lines and "\ No newline" do not take up line numbers in the new file
      } else inHunk = false
    }
  }
  return chunks
}

// Files a patch only mentions as binary ("Binary files a/x and b/x differ"), with their commit when the patch came from git show. UTF-16 text files land here.
export function binaryFiles(patch: string): { commit?: string; file: string }[] {
  if (!patch.includes('Binary files ')) return []
  const out: { commit?: string; file: string }[] = []
  let commit: string | undefined
  for (const raw of patch.split('\n')) {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw
    if (line.startsWith('commit:')) commit = line.slice(7, 19)
    else if (line.startsWith('Binary files ')) {
      const m = /^Binary files .* and [a-z]\/(.+) differ$/.exec(line)
      if (m) out.push(commit === undefined ? { file: m[1]! } : { commit, file: m[1]! })
    }
  }
  return out
}

// allow: the project's own allowlist (test data directories, .example files); the whole file is not scanned
export function scanPatch(engine: Engine, patch: string, allow: (path: string) => boolean): Leak[] {
  const leaks: Leak[] = []
  for (const chunk of addedLines(patch)) {
    if (chunk.lines.length === 0 || allow(chunk.file) || pathSkipped(engine.rules, chunk.file)) continue
    // join consecutive added lines into one piece to scan (so that things spanning lines, such as private keys, are recognized), then map positions back to line numbers
    const text = chunk.lines.map(l => l.text).join('\n')
    const starts: number[] = []
    let off = 0
    for (const l of chunk.lines) {
      starts.push(off)
      off += l.text.length + 1
    }
    for (const f of findAll(engine, text, { path: chunk.file })) {
      let idx = 0
      while (idx + 1 < starts.length && starts[idx + 1]! <= f.start) idx += 1
      const leak: Leak = { file: chunk.file, line: chunk.lines[idx]!.no, type: f.type }
      if (chunk.commit !== undefined) leak.commit = chunk.commit
      leaks.push(leak)
    }
  }
  return leaks
}

// Scan the whole file content as if every line were added (a new file not yet tracked by git)
export function scanWholeFile(engine: Engine, file: string, content: string, allow: (path: string) => boolean): Leak[] {
  if (allow(file) || pathSkipped(engine.rules, file)) return []
  const plain = unwide(content) ?? content
  return findAll(engine, plain, { path: file }).map(f => ({
    file,
    line: plain.slice(0, f.start).split('\n').length,
    type: f.type,
  }))
}

export const formatLeaks = (leaks: Leak[], max = 20): string => {
  const rows = leaks.slice(0, max).map(l => `${l.commit === undefined ? '' : `${l.commit} `}${l.file}:${l.line}:${l.type}`)
  if (leaks.length > max) rows.push(`…还有 ${leaks.length - max} 处`)
  return rows.join('\n')
}

// Places a person has checked, listed in .gitleaksignore at the top of the repository in gitleaks' own format, one per line:
// <full commit id>:<file>:<rule>:<line>. Only lines that name a commit count, so nothing that is not committed yet can be let through.
export type Checked = { commit: string; file: string; line: number }
export function parseIgnore(text: string): Checked[] {
  const out: Checked[] = []
  for (const raw of text.split(/\r?\n/)) {
    const m = /^([0-9a-f]{40}):(.+):[^:]+:(\d+)$/i.exec(raw.trim())
    if (m) out.push({ commit: m[1]!.toLowerCase(), file: m[2]!, line: Number(m[3]) })
  }
  return out
}

// Commit, file and line must all agree; the rule is not compared (a value registered from a secrets file has no rule name gitleaks knows)
export const isChecked = (list: Checked[], l: Leak): boolean =>
  l.commit !== undefined && list.some(c => c.commit.startsWith(l.commit!.toLowerCase()) && c.file === l.file && c.line === l.line)
