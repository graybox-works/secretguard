#!/usr/bin/env node
// The test environment cannot read real files, so before testing, a copy is generated from rules/*.toml for the tests. The generated file is not committed: rules/ is the only source of the rules.
import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const names = ['gitleaks', 'secretguard', 'prompt']
const body = names
  .map(n => `export const ${n}Toml: string = ${JSON.stringify(readFileSync(join(root, 'rules', `${n}.toml`), 'utf8'))}\n`)
  .join('')
writeFileSync(join(root, 'tests', 'rules.generated.ts'), `// Generated from rules/*.toml by scripts/gen-fixtures.mjs; do not edit by hand\n${body}`)
