// Uses a real bash to check placeholder substitution: in every quoting position, does the child process get the exact original value, and does the command text contain the value?
// Usage: node --import ./scripts/ts-resolve.mjs tests-node/fill-real.mjs
// The values are odd strings built on the spot (spaces, $, quotes, backticks, backslashes, wildcards), not real secrets.
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'

import { fillBash } from '../src/shell.ts'

const BASH = process.env.CLAUDE_CODE_GIT_BASH_PATH
  ?? (process.platform === 'win32' ? ['C:/Program Files/Git/bin/bash.exe', 'C:/Program Files (x86)/Git/bin/bash.exe'].find(p => fs.existsSync(p)) : undefined)
  ?? 'bash'

const A = ['a b', '$HOME', '"q"', "'s'", '`id`', '\\n', '*', '&|;', '<x>', '!1', '%s', '#h'].join('')
const B = 'second-' + 'value with  two spaces'
const valueOf = name => ({ A, B })[name]

// [description, command, expected stdout]
const cases = [
  ['no quotes', 'printf "%s" {{secret:A}}', A],
  ['inside double quotes', 'printf "%s" "{{secret:A}}"', A],
  ['inside single quotes', "printf '%s' '{{secret:A}}'", A],
  ['inside single quotes, with text around', "printf '%s' 'pw={{secret:A}}&x=1'", `pw=${A}&x=1`],
  ['inside $\'…\'', "printf '%s' $'x{{secret:A}}y'", `x${A}y`],
  ['right next to other text', 'printf "%s" pw={{secret:A}}', `pw=${A}`],
  ['inside $( ), no quotes', 'printf "%s" "$(printf "%s" {{secret:A}})"', A],
  ['inside $( ), single quotes', 'printf "%s" "[$(printf "%s" \'{{secret:A}}\')]"', `[${A}]`],
  ['inside backticks', 'printf "%s" "`printf "%s" {{secret:B}}`"', B],
  ['expanding heredoc', 'cat <<EOF\nline {{secret:A}} end\nEOF', `line ${A} end\n`],
  ['<<- heredoc', 'cat <<-EOF\n\tv={{secret:B}}\n\tEOF', `v=${B}\n`],
  ['literal heredoc', "cat <<'EOF'\nline {{secret:A}} end\nEOF", `line ${A} end\n`],
  ['command after a heredoc', 'cat <<EOF\n{{secret:B}}\nEOF\nprintf "%s" {{secret:A}}', `${B}\n${A}`],
  ['two together, used repeatedly', 'printf "%s|%s|%s" {{secret:A}} "{{secret:B}}" \'{{secret:A}}\'', `${A}|${B}|${A}`],
  ['pipe and variable assignment', 'X={{secret:A}}; printf "%s" "$X" | cat', A],
  ['not replaced inside a comment', 'printf ok # {{secret:A}}', 'ok'],
  ['after an escaped quote', 'printf "%s" "a\\"{{secret:B}}\\"b"', `a"${B}"b`],
  ['unregistered name left as is', 'printf "%s" "{{secret:NOPE}}"', '{{secret:NOPE}}'],
]

let bad = 0
for (const [what, command, want] of cases) {
  const filled = fillBash(command, valueOf)
  const r = spawnSync(BASH, ['-c', filled.command], { env: { ...process.env, ...filled.env }, encoding: 'utf8' })
  const literal = /<<\s*-?\s*'/.test(command)
  const inText = filled.command.includes(A) || filled.command.includes(B)
  const ok = r.status === 0 && r.stdout === want && (literal || !inText)
  if (!ok) bad += 1
  // Output says only pass or fail and the lengths, never the value
  console.log(`${ok ? 'pass' : 'FAIL'}  ${what}${ok ? '' : ` (exit code ${r.status}, output length ${r.stdout?.length}, expected length ${want.length}, command text ${inText ? 'contains' : 'does not contain'} the value)`}`)
}
console.log(`\nReal bash check finished (${spawnSync(BASH, ['--version'], { encoding: 'utf8' }).stdout.split('\n')[0]}): ${cases.length} checks, ${bad} FAIL`)
process.exit(bad === 0 ? 0 : 1)
