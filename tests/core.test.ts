// Core pure functions: rule file parsing, Go regex conversion, card numbers, secret file parsing, shell command splitting, patch scanning, paths, hashing.
import { expect, test } from 'claude-code/testing'

import { brand, luhn, scanCards } from '../src/card'
import { findAll, maskText, nameFor, randomLooking } from '../src/detect'
import { addedLines, scanPatch } from '../src/gitscan'
import { relTo, resolvePath, showPath } from '../src/paths'
import { isChecked, parseIgnore } from '../src/gitscan'
import { connWithoutPassword } from '../src/registry'
import { Registry, ambientLeftover, appendDotenv, envWorthGuarding, base64Fragments, parseAwsCredentials, parseDotenv, privateKeyLines, urlPassword, worthGuarding } from '../src/registry'
import { entropy, goToJs, loadRules, scanRules, wordyIdentifier } from '../src/rules'
import { fingerprint, sha256Hex } from '../src/sha256'
import { commitShape, expandVars, fillBash, fillPowerShell, gitCall, globToRegExp, looksLikeGit, pushShape, readCandidates, simples } from '../src/shell'
import { parseToml } from '../src/toml'

import { gitleaksToml, secretguardToml } from './rules.generated'
import { MUST, MUST_NOT, WORDY, card, engine, rnd } from './samples'

test('SHA-256 matches the standard results (empty string, multi-byte, across blocks)', () => {
  expect(sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
  expect(sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
  expect(sha256Hex('密钥🔑')).toBe('757307564cf3213a8a08f7bf77569528fd8a9f76c316e2a45f18594ae7c18a44')
  expect(sha256Hex('a'.repeat(55))).toBe('9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318')
  expect(sha256Hex('a'.repeat(56))).toBe('b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a')
  expect(sha256Hex('a'.repeat(200))).toBe('c2a908d98f5df987ade41b5fce213067efbcc21ef2240212a41e54b5e7c28ae5')
  // Fingerprint: same salt and value give the same result, a different salt changes it; only 6 characters, so the value cannot be recovered
  expect(fingerprint('s1', 'v')).toBe(fingerprint('s1', 'v'))
  expect(fingerprint('s1', 'v')).not.toBe(fingerprint('s2', 'v'))
  expect(fingerprint('s1', 'v')).toMatch(/^[0-9a-f]{6}$/)
})

test('TOML: every syntax the gitleaks rule file uses is parsed; unparseable input fails with a line number', () => {
  const doc = parseToml([
    'title = "x" # 注释',
    '[allowlist]',
    'paths = [',
    "    '''(^|/)go\\.sum$''',",
    '    "a\\tb\\u0041",',
    ']',
    '[[rules]]',
    'id = "one"',
    "regex = '''a\"b'c\\d'''",
    'entropy = 3.5',
    'secretGroup = 2',
    'keywords = ["k1", "k2",]',
    '[[rules.allowlists]]',
    'condition = "AND"',
    "regexes = ['x']",
    '[[rules]]',
    'id = "two"',
    'multi = """',
    'line1',
    'line2"""',
    'flag = true',
  ].join('\n')) as { title: string; allowlist: { paths: string[] }; rules: { id: string; regex?: string; entropy?: number; secretGroup?: number; keywords?: string[]; allowlists?: { condition: string }[]; multi?: string; flag?: boolean }[] }
  expect(doc.title).toBe('x')
  expect(doc.allowlist.paths).toEqual(['(^|/)go\\.sum$', 'a\tbA'])
  expect(doc.rules.length).toBe(2)
  expect(doc.rules[0]!.regex).toBe('a"b\'c\\d')
  expect(doc.rules[0]!.entropy).toBe(3.5)
  expect(doc.rules[0]!.secretGroup).toBe(2)
  expect(doc.rules[0]!.keywords).toEqual(['k1', 'k2'])
  expect(doc.rules[0]!.allowlists![0]!.condition).toBe('AND')
  expect(doc.rules[1]!.multi).toBe('line1\nline2')
  expect(doc.rules[1]!.flag).toBe(true)
  expect(() => parseToml('a = 1\nb = \n')).toThrow('第 2 行')
  expect(() => parseToml('a = "没收尾')).toThrow('第 1 行')
})

test('Go regex to JS: (?i) lasts until the closing parenthesis, named groups, \\z, POSIX classes, a leading ] inside brackets', () => {
  const re = (go: string, flags = ''): RegExp => new RegExp(goToJs(go), flags)
  expect(re('(?i)abc').test('xABCx')).toBe(true)
  expect(re('a(?i)bc').test('aBC')).toBe(true)
  expect(re('a(?i)bc').test('ABC')).toBe(false)
  expect(re('(a(?i)b)c').test('aBc')).toBe(true)
  expect(re('(a(?i)b)c').test('aBC')).toBe(false)
  expect(re('(?i)a|b').test('B')).toBe(true)
  expect(re('x(?-i:Ab)').test('xAb')).toBe(true)
  expect(re('(?P<name>\\d+)').exec('a42')!.groups!.name).toBe('42')
  expect(re('ab\\z').test('ab')).toBe(true)
  expect(re('ab\\z').test('ab\n')).toBe(false)
  expect(re('^[[:alnum:]_]+$').test('aZ9_')).toBe(true)
  expect(re('^[]a]+$').test(']a]')).toBe(true)
  expect(re('^[^]a]+$').test('xyz')).toBe(true)
  expect(re('\\Qa.b\\E').test('a.b')).toBe(true)
  expect(re('\\Qa.b\\E').test('aXb')).toBe(false)
  expect(re('(?s)a.b').test('a\nb')).toBe(true)
  expect(re('\\x60').test('`')).toBe(true)
})

test('Rules: keyword prefilter, entropy, which capture group, per-rule and global allowlists, rules with a path', () => {
  const set = loadRules([
    '[allowlist]',
    "regexes = ['''^skipme''']",
    "paths = ['''(^|/)vendor/''']",
    '[[rules]]',
    'id = "tok"',
    "regex = '''tok_([a-z0-9]{12})'''",
    'entropy = 2.5',
    'keywords = ["tok_"]',
    '[[rules.allowlists]]',
    "regexes = ['''^0+$''']",
    '[[rules]]',
    'id = "second-group"',
    "regex = '''(id)=(\\w{6,})'''",
    'secretGroup = 2',
    '[[rules]]',
    'id = "only-in-env"',
    "path = '''\\.env$'''",
    "regex = '''PIN=(\\d{6})'''",
    '[[rules]]',
    'id = "path-only"',
    "path = '''\\.p12$'''",
  ].join('\n'))
  expect(set.skipped).toEqual([{ id: 'path-only', why: '只有 path 没有 regex' }])
  const ids = (text: string, path?: string): string[] => scanRules(set, text, path).map(h => `${h.rule}:${text.slice(h.secretStart, h.secretEnd)}`)
  expect(ids('x tok_a8k2m9q4z7c1 y')).toEqual(['tok:a8k2m9q4z7c1'])
  // Not enough entropy (repeated characters), allowed by the rule, allowed globally
  expect(ids('tok_aaaaaaaaaaaa')).toEqual([])
  expect(ids('tok_000000000000')).toEqual([])
  expect(ids('id=skipme123')).toEqual([])
  expect(ids('id=abcdef12')).toEqual(['second-group:abcdef12'])
  expect(ids('tok_a8k2m9q4z7c1', 'vendor/lib.js')).toEqual([])
  expect(ids('PIN=123456')).toEqual([])
  expect(ids('PIN=123456', 'app/.env')).toEqual(['only-in-env:123456'])
  expect(entropy('aaaa')).toBe(0)
  expect(entropy('abcd')).toBe(2)
})

test('Card numbers: check digit, card network, separators, test card numbers allowed, ones glued to letters or digits do not count', () => {
  expect(luhn(card('453914880343646'))).toBe(true)
  expect(luhn('4539148803436468')).toBe(false)
  expect(brand(card('453914880343646'))).toBe('visa')
  expect(brand(card('542523343010990'))).toBe('mastercard')
  expect(brand(card('37288912345678'))).toBe('amex')
  expect(brand('1234567890123452')).toBeUndefined()
  // Digit counts no longer issued are not recognized: 13-digit Visa, 12-15 digit Maestro; 14 digits is only Diners, 15 digits is only Amex
  expect(brand(card('412345678901'))).toBeUndefined()
  expect(brand(card('50123456789'))).toBeUndefined()
  expect(brand(card('62123456789012'))).toBeUndefined()
  expect(brand(card('3622720627166'))).toBe('diners')
  expect(brand(card('3912345678901'))).toBeUndefined()
  expect(brand(card('501234567890123'))).toBe('maestro')
  const visa = card('453914880343646')
  expect(scanCards(`a ${visa} b`).map(h => h.digits)).toEqual([visa])
  expect(scanCards(`${visa.slice(0, 4)}-${visa.slice(4, 8)}-${visa.slice(8, 12)}-${visa.slice(12)}`).length).toBe(1)
  expect(scanCards('4242424242424242 5555 5555 5555 4444').length).toBe(0)
  expect(scanCards(`id${visa}`).length).toBe(0)
  expect(scanCards(`${visa}0`).length).toBe(0)
  expect(scanCards('4444444444444444').length).toBe(0)
  // With separators the grouping must look like a card number: one inside a run of digits is recognized, digits forced together across spaces are not
  expect(scanCards(`09 354 09 ${visa.replace(/(\d{4})(?=\d)/g, '$1 ')} 09 364`).map(h => h.digits)).toEqual([visa])
  expect(scanCards(`${visa.slice(0, 6)} ${visa.slice(6, 9)} ${visa.slice(9)}`).length).toBe(0)
  expect(scanCards(`${visa.slice(0, 4)} ${visa.slice(4, 8)}-${visa.slice(8, 12)} ${visa.slice(12)}`).length).toBe(0)
  expect(scanCards(`${visa} ${visa}`).length).toBe(2)
  // Decimals and phone numbers with a + are not card numbers
  expect(scanCards(`6.${visa}`).length).toBe(0)
  expect(scanCards(`${visa}.25`).length).toBe(0)
  expect(scanCards(`+${card('628123456789')}`).length).toBe(0)
  expect(scanCards(`卡号${visa}。`).length).toBe(1)
  // Joined to other letters or digits by a hyphen or underscore it is an ID; followed by a hyphen plus Chinese text, or a space plus a security code, it is still a card number
  for (const glued of [`card-${visa}`, `${visa}-code`, `gift_${visa}`, `${visa}_v2`, `2026-${visa}`, `${visa}-12`, `a1-${visa}`]) expect(scanCards(glued).length).toBe(0)
  for (const real of [`${visa}-已挂失`, `${visa} 123`, `尾号-${visa}`, `(${visa})`, `"${visa}"`, `pan:${visa},`]) expect(scanCards(real).length).toBe(1)
  // Starting with year, month, day, hour, minute, second is a timestamp (picked on purpose so it passes the check digit)
  for (let i = 0, n = 0; i < 1000 && n < 5; i += 1) {
    const stamp = `20261129061823${String(i).padStart(3, '0')}`
    if (!luhn(stamp)) continue
    n += 1
    expect(scanCards(`dir ${stamp} x`).length).toBe(0)
  }
  // After masking only the last 4 digits remain
  expect(maskText(engine(), `pan=${visa}`).text).toBe(`pan=[卡号: 尾号 ${visa.slice(-4)}]`)
})

test('dotenv: quotes, escapes, multi-line values, comments, export; appending a line leaves other lines alone and keeps the line ending style', () => {
  const env = parseDotenv([
    '# 注释',
    'A=plain value # 尾注',
    'export B="quo\\"ted\\nline"',
    "C='single # not comment'",
    'D="multi',
    'line"',
    'E=',
    'F=has#hash',
    'not a line',
  ].join('\n'))
  expect(env).toEqual([
    { key: 'A', value: 'plain value' },
    { key: 'B', value: 'quo"ted\nline' },
    { key: 'C', value: 'single # not comment' },
    { key: 'D', value: 'multi\nline' },
    { key: 'E', value: '' },
    { key: 'F', value: 'has#hash' },
  ])
  expect(appendDotenv('', 'K', 'v1')).toBe('K=v1\n')
  expect(appendDotenv('A=1', 'K', 'v1')).toBe('A=1\nK=v1\n')
  expect(appendDotenv('A=1\r\nB=2\r\n', 'K', 'v1')).toBe('A=1\r\nB=2\r\nK=v1\r\n')
  // Values with spaces, #, quotes, or $ read back unchanged after being written
  for (const v of ['has space', 'a#b', `it's "x"`, 'pa$$w0rd`x', 'line1\nline2', ' lead', 'back\\slash']) {
    expect(parseDotenv(appendDotenv('X=1\n', 'K', v)).find(e => e.key === 'K')?.value).toBe(v)
  }
})

test('Secret files: AWS credentials, private keys, connection string passwords; which values are worth registering', () => {
  const aws = parseAwsCredentials(`[default]\naws_access_key_id = AKIDEXAMPLE1\naws_secret_access_key = ${['abcdEFGH', '1234/+xyz'].join('')}\n[prod]\naws_session_token=tok123456\nregion = us-east-1\n`)
  expect(aws.map(a => a.label)).toEqual(['aws default aws_access_key_id', 'aws default aws_secret_access_key', 'aws prod aws_session_token'])
  const body = [rnd(64, 'abcdefABCDEF0123456789+/', 1), rnd(64, 'abcdefABCDEF0123456789+/', 2), rnd(20, 'abcdef0123456789', 3)]
  const pem = `-----BEGIN OPENSSH ${'PRIVATE'} KEY-----\n${body.join('\n')}\n-----END OPENSSH ${'PRIVATE'} KEY-----\n`
  // Private keys are registered line by line; a short tail shorter than a full line is not registered (too short, masking it everywhere would cause false positives)
  expect(privateKeyLines(pem)).toEqual(body.slice(0, 2))
  expect(urlPassword(`postgres://app:${'s3cr3t'}${'PW'}@db:5432/x`)).toBe(`${'s3cr3t'}${'PW'}`)
  expect(urlPassword('https://example.org/x')).toBeUndefined()
  expect(worthGuarding('DB_PASSWORD', 'hunter2', false)).toBe(true)
  expect(worthGuarding('DB_PASSWORD', '12345', false)).toBe(false)
  expect(worthGuarding('DB_HOST', 'db.internal.example.org', false)).toBe(false)
  expect(worthGuarding('DB_PORT', '5432', false)).toBe(false)
  expect(worthGuarding('APP_NAME', 'demo-app', false)).toBe(false)
  expect(worthGuarding('SOMETHING', 'Xk9mQ2vL7p', false)).toBe(true)
  expect(worthGuarding('DB_HOST', 'whatever-value', true)).toBe(true)
  expect(worthGuarding('API_KEY', '${OTHER}', false)).toBe(false)
})

test('Registry: whole-value matching, transformed forms, longer values matched first, too-short values not registered', () => {
  const r = new Registry()
  expect(r.add('abc', 'SHORT')).toBe(false)
  expect(r.add('hunter2!', 'A')).toBe(true)
  expect(r.add('hunter2!extra', 'B')).toBe(true)
  expect(r.add('hunter2!', 'DUP')).toBe(false)
  expect(r.size).toBe(2)
  const eng = { ...engine(), registry: r }
  expect(findAll(eng, 'x hunter2!extra y').map(f => f.type)).toEqual(['登记值 B'])
  expect(findAll(eng, `b64 ${btoa('hunter2!')}`).map(f => f.type)).toEqual(['登记值 A'])
  expect(findAll(eng, `hex ${[...'hunter2!'].map(c => c.charCodeAt(0).toString(16)).join('')}`).map(f => f.value)).toEqual(['hunter2!'])
  expect(findAll(eng, 'rev !2retnuh').length).toBe(1)
  // A transformed form has the same fingerprint as the original: the model can tell it is the same secret
  expect(maskText(eng, btoa('hunter2!')).text).toBe(maskText(eng, 'hunter2!').text)
})

test('Naming: first look at "name =", then the rule, then the surrounding text; names that do not look like secret names get _SECRET appended', () => {
  const eng = engine()
  const name = (text: string): string => {
    const f = findAll(eng, text, { isPrompt: true })[0]
    return f === undefined ? '(not recognized)' : nameFor(text, f)
  }
  const gh = `ghp_${rnd(36, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', 9)}`
  expect(name(`MY_GH_TOKEN=${gh}`)).toBe('MY_GH_TOKEN')
  expect(name(`"deployKey": "${gh}"`)).toBe('DEPLOY_KEY')
  expect(name(`就这个 ${gh}`)).toBe('GITHUB_PAT')
  expect(name(`postgres://app:${rnd(12, 'abcdef0123456789XYZ', 4)}@db/x`)).toBe('POSTGRES_PASSWORD')
  expect(name(`Authorization: Bearer ${rnd(40, 'abcdefghijklmnopqrstuvwxyz0123456789', 5)}`)).toBe('BEARER_TOKEN')
  expect(name(`生产服务器的密码是 ${'Xk9m'}${'Q2vL'}`)).toBe('PROD_SERVER_PASSWORD')
  expect(name('stripe 的 key 是 Xk9mQ2vL7pR4')).toBe('STRIPE_KEY')
  expect(name(`region: ${gh}`)).toBe('REGION_SECRET')
})

test('Random-looking strings: only high-entropy mixed strings count; commit hashes, UUIDs, image encodings, and identifiers made of words do not', () => {
  const eng = engine()
  expect(randomLooking(eng, `x ${rnd(32, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', 7)} y`, [])).toBe(1)
  expect(randomLooking(eng, `commit ${rnd(40, '0123456789abcdef', 8)}`, [])).toBe(0)
  expect(randomLooking(eng, '3f2b8c1e-9a4d-4e7f-b6a1-0c5d2e8f7a93', [])).toBe(0)
  expect(randomLooking(eng, 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk', [])).toBe(0)
  expect(randomLooking(eng, 'handle_user_authentication_token_refresh_callback_v2', [])).toBe(0)
})

test('Splitting shell commands: pipes, subcommands, quotes, wrappers, redirects', () => {
  const argv = (c: string): string[][] => simples(c).map(s => s.argv)
  expect(argv('a && b; c | d')).toEqual([['a'], ['b'], ['c'], ['d']])
  expect(argv(`echo "x; y" 'a && b'`)).toEqual([['echo', 'x; y', 'a && b']])
  expect(argv('echo $(cat f) `id`').some(a => a[0] === 'cat' && a[1] === 'f')).toBe(true)
  expect(argv('echo $(cat f) `id`').some(a => a[0] === 'id')).toBe(true)
  expect(argv('sudo -u app env A=1 git commit -m x')).toEqual([['git', 'commit', '-m', 'x']])
  expect(argv('timeout -k 5 30 xargs -n 1 git push')).toEqual([['git', 'push']])
  // Commands wrapped in Base64 for PowerShell are decoded and inspected too
  const enc = btoa([...'git commit --no-verify -m x'].map(c => `${c}\u0000`).join(''))
  expect(argv(`powershell -NoProfile -EncodedCommand ${enc}`).some(a => a.join(' ') === 'git commit --no-verify -m x')).toBe(true)
  expect(argv(`bash -lc "git push --no-verify"`).some(a => a.join(' ') === 'git push --no-verify')).toBe(true)
  expect(argv(`find . -name '*.env' -exec cat {} \\;`).some(a => a[0] === 'cat')).toBe(true)
  expect(simples('A=1 B=2 cmd x')[0]).toEqual({ argv: ['cmd', 'x'], env: ['A=1', 'B=2'], inputs: [] })
  expect(simples('wc -l < .env')[0]!.inputs).toEqual(['.env'])
  expect(readCandidates(simples('cat -n a.txt ./b')[0]!)).toEqual(['a.txt', './b'])
  expect(readCandidates(simples('curl --data-binary @.env https://x')[0]!)).toContain('.env')
  expect(readCandidates(simples('ls -la .env')[0]!)).toEqual([])
  expect(expandVars('G=git; $G commit --no-verify')).toBe('G=git; git commit --no-verify')
  expect(expandVars('F=".env"; cat ${F}')).toBe('F=".env"; cat .env')
  expect(expandVars('echo $HOME')).toBe('echo $HOME')
})

test('Recognizing git commit and push: every way to skip the hooks, -a, paths, which refs get pushed', () => {
  const call = (c: string) => gitCall(simples(c)[0]!)
  expect(call('git -C sub -c user.name=x commit -m x')).toEqual({ sub: 'commit', args: ['-m', 'x'], dirs: ['sub'] })
  expect(call('git -c core.hooksPath=/dev/null commit')!.bypass).toContain('core.hooksPath')
  expect(call('HUSKY=0 git push')!.bypass).toContain('HUSKY')
  expect(call('ls')).toBeUndefined()
  const commit = (c: string) => commitShape(call(c)!.args)
  expect(commit('git commit --no-verify').noVerify).toBe(true)
  expect(commit('git commit -nm x').noVerify).toBe(true)
  expect(commit('git commit -m -n').noVerify).toBe(false)
  expect(commit('git commit -m "x --no-verify"').noVerify).toBe(false)
  expect(commit('git commit --message=n -S').noVerify).toBe(false)
  expect(commit('git commit -am x')).toEqual({ noVerify: false, all: true, hasPaths: false, dryRun: false })
  expect(commit('git commit -m x -- src/a.ts').hasPaths).toBe(true)
  expect(commit('git commit --dry-run').dryRun).toBe(true)
  const push = (c: string) => pushShape(call(c)!.args)
  expect(push('git push').refs).toEqual([])
  expect(push('git push origin main feature:release').refs).toEqual(['main', 'feature'])
  expect(push('git push -u origin HEAD').refs).toEqual(['HEAD'])
  expect(push('git push --all').wide).toBe(true)
  expect(push('git push --tags').wide).toBe(true)
  expect(push('git push --mirror').wide).toBe(true)
  expect(push('git push --no-verify origin main').noVerify).toBe(true)
  expect(push('git push origin :old').isDelete).toBe(true)
  expect(push('git push -n').dryRun).toBe(true)
})

test('Patch scan: only added lines, line numbers match the new file, multi-line private keys are recognized, each commit is reported separately', () => {
  const gh = `ghp_${rnd(36, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', 11)}`
  const patch = [
    'commit:1111111111111111111111111111111111111111',
    '',
    'diff --git a/a.ts b/a.ts',
    '--- a/a.ts',
    '+++ b/a.ts',
    '@@ -10,2 +10,3 @@ fn',
    ' keep',
    `-const old = "${gh}"`,
    `+const t = "${gh}"`,
    '+const u = 1',
    'commit:2222222222222222222222222222222222222222',
    '',
    'diff --git a/gone.txt b/gone.txt',
    '--- a/gone.txt',
    '+++ /dev/null',
    '@@ -1,1 +0,0 @@',
    `-${gh}`,
    'diff --git "a/dir/\\344\\270\\255.txt" "b/dir/x y.txt"',
    '--- /dev/null',
    '+++ "b/dir/x y.txt"',
    '@@ -0,0 +1,2 @@',
    '+line',
    `+token=${gh}`,
    '\\ No newline at end of file',
  ].join('\n')
  const chunks = addedLines(patch)
  expect(chunks.map(c => `${c.commit} ${c.file} ${c.lines.map(l => l.no).join(',')}`)).toEqual(['111111111111 a.ts 11,12', '222222222222 dir/x y.txt 1,2'])
  expect(scanPatch(engine(), patch, () => false)).toEqual([
    { commit: '111111111111', file: 'a.ts', line: 11, type: 'github-pat' },
    { commit: '222222222222', file: 'dir/x y.txt', line: 2, type: 'github-pat' },
  ])
  expect(scanPatch(engine(), patch, p => p === 'a.ts').length).toBe(1)
  const key = [`-----BEGIN RSA ${'PRIVATE'} KEY-----`, rnd(64, 'abcdefABCDEF0123456789+/', 12), rnd(64, 'abcdefABCDEF0123456789+/', 13), `-----END RSA ${'PRIVATE'} KEY-----`]
  const keyPatch = `diff --git a/k b/k\n--- /dev/null\n+++ b/k\n@@ -0,0 +5,4 @@\n${key.map(l => `+${l}`).join('\n')}\n`
  expect(scanPatch(engine(), keyPatch, () => false)).toEqual([{ file: 'k', line: 5, type: 'private-key' }])
})

test('Paths: ~, $HOME, %USERPROFILE%, Git Bash /c/, .., relative; the form shown to people has no user name', () => {
  const r = (raw: string, win = true): string => resolvePath('C:/proj/sub', raw, 'C:/Users/u', win)
  expect(r('.env')).toBe('C:/proj/sub/.env')
  expect(r('../.env')).toBe('C:/proj/.env')
  expect(r('./a/../b/./c')).toBe('C:/proj/sub/b/c')
  expect(r('~/.aws/credentials')).toBe('C:/Users/u/.aws/credentials')
  expect(r('$HOME/.ssh/id_rsa')).toBe('C:/Users/u/.ssh/id_rsa')
  expect(r('${HOME}/.netrc')).toBe('C:/Users/u/.netrc')
  expect(r('%USERPROFILE%\\.aws\\credentials')).toBe('C:/Users/u/.aws/credentials')
  expect(r('/c/Users/u/.env')).toBe('C:/Users/u/.env')
  expect(r('/mnt/d/x')).toBe('D:/x')
  expect(r('c:\\proj\\.env')).toBe('C:/proj/.env')
  expect(r('"quoted/.env"')).toBe('C:/proj/sub/quoted/.env')
  expect(resolvePath('/home/u/p', '../.env', '/home/u', false)).toBe('/home/u/.env')
  expect(resolvePath('/home/u/p', '/c/x', '/home/u', false)).toBe('/c/x')
  expect(relTo('C:/proj', 'c:/PROJ/a/b', true)).toBe('a/b')
  expect(showPath('C:/proj', 'C:/Users/u', 'C:/Users/u/.aws/credentials', true)).toBe('~/.aws/credentials')
  expect(showPath('C:/proj', 'C:/Users/u', 'D:/x/y', true)).toBe('D:/x/y')
  expect(globToRegExp('c:/proj/.env*').test('c:/proj/.env.local')).toBe(true)
  expect(globToRegExp('c:/proj/*.env').test('c:/proj/sub/x.env')).toBe(false)
})

test('Placeholder to real value (Bash): the value goes through an environment variable, written so the variable is readable in the surrounding quotes', () => {
  const val = (n: string): string | undefined => ({ A: 'va', B: 'vb' } as Record<string, string>)[n]
  const f = (c: string): string => fillBash(c, val).command
  expect(f('echo {{secret:A}}')).toBe('echo "${__SG_0}"')
  expect(f('curl -d "pw={{secret:A}}&u={{secret:B}}&again={{secret:A}}"')).toBe('curl -d "pw=${__SG_0}&u=${__SG_1}&again=${__SG_0}"')
  expect(f("echo '{{secret:A}}'")).toBe('echo \'\'"${__SG_0}"\'\'')
  expect(f("echo $'x{{secret:A}}y'")).toBe('echo $\'x\'"${__SG_0}"$\'y\'')
  expect(f('echo "$(printf %s {{secret:A}})"')).toBe('echo "$(printf %s "${__SG_0}")"')
  expect(f('echo "it\'s {{secret:A}}"')).toBe('echo "it\'s ${__SG_0}"')
  expect(f('cat <<EOF\npw={{secret:A}}\nEOF\necho {{secret:B}}')).toBe('cat <<EOF\npw=${__SG_0}\nEOF\necho "${__SG_1}"')
  // A verbatim heredoc cannot read variables, so the value has to be written directly
  expect(f("cat <<'EOF'\npw={{secret:A}}\nEOF")).toBe("cat <<'EOF'\npw=va\nEOF")
  expect(f('echo {{secret:NOPE}}')).toBe('echo {{secret:NOPE}}')
  expect(f('echo hi # 用 {{secret:A}}')).toBe('echo hi # 用 (密钥)')
  expect(f('curl "http://x/#{{secret:A}}"')).toBe('curl "http://x/#${__SG_0}"')
  expect(JSON.stringify(fillBash('echo {{secret:A}} {{secret:B}} {{secret:A}}', val).env)).toBe('{"__SG_0":"va","__SG_1":"vb"}')
})

test('Placeholder to real value (PowerShell): escaped for the surrounding quotes before being written in', () => {
  const tricky = 'a\'b$c"d`e'
  const f = (c: string): string => fillPowerShell(c, n => (n === 'A' ? tricky : undefined))
  expect(f("curl -H 'X: {{secret:A}}'")).toBe("curl -H 'X: a''b$c\"d`e'")
  expect(f('curl -H "X: {{secret:A}}"')).toBe('curl -H "X: a\'b`$c`"d``e"')
  expect(f('Write-Output {{secret:A}}')).toBe("Write-Output 'a''b$c\"d`e'")
  expect(f('Write-Output {{secret:NOPE}}')).toBe('Write-Output {{secret:NOPE}}')
})

test('A registered value inside Base64 is recognized too (the "user:password" in a Basic auth header, with an extra newline), as are form encoding and uppercase hex', () => {
  const pw = `Zx${rnd(14, 'abcdefghijkmnpqrstuvwxyz23456789', 21)}!q`
  const r = new Registry()
  r.add(pw, 'DB_PASSWORD')
  const b64 = (s: string): string => btoa(s)
  for (const user of ['a', 'ab', 'abc', 'admin', 'deploy-bot']) {
    const header = `Authorization: Basic ${b64(`${user}:${pw}`)}`
    const hits = r.find(header)
    expect(hits.length).toBeGreaterThan(0)
    expect(hits[0]!.value).toBe(pw)
  }
  expect(r.find(b64(`${pw}\n`)).length).toBeGreaterThan(0)
  expect(r.find(b64(`{"password":"${pw}"}`)).length).toBeGreaterThan(0)
  expect(base64Fragments('short')).toEqual([])
  const spaced = `my pass ${rnd(8, 'abcdefgh', 3)}`
  r.add(spaced, 'SPACED')
  expect(r.find(`p=${spaced.replace(/ /g, '+')}&x=1`)[0]?.value).toBe(spaced)
  const hexUp = [...new TextEncoder().encode(pw)].map(x => x.toString(16).padStart(2, '0')).join('').toUpperCase()
  expect(r.find(`0x${hexUp}`)[0]?.value).toBe(pw)
  // The same value appearing several times in a row: each is reported separately, overlapping ones are not
  expect(r.find(`${pw}${pw} ${pw}`).filter(k => k.end - k.start === pw.length).length).toBe(3)
})

test('Only its own mask format is not re-detected: wrapping a real secret in that format does not fool it, and registered values are masked everywhere', () => {
  const gh = `ghp_${rnd(36, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', 11)}`
  const pw = `Qw${rnd(10, 'abcdefghijkmnpqrstuvwxyz23456789', 12)}`
  const e = { ...engine({ DB_PASSWORD: pw }), names: { has: (n: string) => n === 'REAL' } }
  expect(maskText(e, `[密钥: ${gh}, abcdef]`).text).not.toContain(gh)
  expect(maskText(e, `[密钥: github-pat, ${gh}]`).text).not.toContain(gh)
  expect(maskText(e, `{{secret:${gh}}}`).text).not.toContain(gh)
  expect(maskText(e, `[密钥: ${pw}, abcdef]`).text).not.toContain(pw)
  expect(maskText(e, `[密钥: 登记值 DB_PASSWORD, 123abc] 后面是 ${pw}`).text).not.toContain(pw)
  // A genuine mask and a genuine placeholder are left as they are; masking a second time changes nothing
  const once = maskText(e, `token ${gh} 和 ${pw} 和 ${card('453914880343646').replace(/(\d{4})(?=\d)/g, '$1 ')}`).text
  expect(once).not.toContain(gh)
  expect(maskText(e, once).text).toBe(once)
  expect(maskText(e, '用 {{secret:REAL}} 登录').text).toBe('用 {{secret:REAL}} 登录')
})

test('The rule speed-up does not change results: running with the leading part removed and added back gives exactly the same hits as running literally, on all samples', () => {
  const fast = engine().rules
  const literal = loadRules(secretguardToml, loadRules(gitleaksToml, undefined, true), true)
  expect(fast.rules.filter(r => r.lead > 0).length).toBeGreaterThan(50)
  expect(literal.rules.filter(r => r.lead > 0).length).toBe(0)
  const texts = [...MUST.map(s => s.text), ...MUST_NOT.map(s => s.text)]
  // Then join them into one big text: when matches sit back to back, "not going past the end of the previous match" must also line up
  texts.push(texts.join(' '), texts.join('\n'), texts.join(''))
  let hits = 0
  for (const t of texts) {
    const a = scanRules(fast, t)
    hits += a.length
    expect(JSON.stringify(a)).toBe(JSON.stringify(scanRules(literal, t)))
  }
  expect(hits).toBeGreaterThan(50)
})

test('Identifiers made of words are not treated as secrets (generic rules only; ones preceded by password are still recognized)', () => {
  for (const id of [...WORDY, 'oauth2ClientCredentials', 'sha256WithRSAEncryption']) {
    expect(wordyIdentifier(id)).toBe(true)
  }
  const random = [
    rnd(24, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', 41),
    `${rnd(18, 'bcdfghjklmnpqrstvwxz', 42)}7`,
    `${rnd(20, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 43)}9`,
    `aB3dE${rnd(10, 'fGhIjKlMnOpQ', 44)}`,
    'sk-live-with.dots=and-equals1',
    // A long all-caps string (a TOTP seed looks like this) and a long lowercase run with no word breaks do not count as words
    'JBSWYADPEHPKEPXP7', 'SOME_CONSTANT_NAME2', 'correcthorsebattery1',
  ]
  for (const s of random) expect(wordyIdentifier(s)).toBe(false)
  const e = engine()
  const types = (t: string): string[] => findAll(e, t).map(f => f.type)
  expect(types(`basicAuth:${WORDY[0]}`)).toEqual([])
  expect(types(`auth_token: ${WORDY[3]}`)).toEqual([])
  expect(types(`auth_token: ${random[0]}`)).toEqual(['generic-api-key'])
  // In conversation: an identifier after token is not stored; one preceded by password is still stored
  const said = (t: string): string[] => findAll(e, t, { isPrompt: true }).map(f => f.type)
  expect(said(`token: ${WORDY[3]}`)).toEqual([])
  expect(said(`password: ${WORDY[3]}`)).toEqual(['named-secret'])
})

test('paths under the hooks directory do not count as a hidden commit or upload command; real ones still do', () => {
  const G = 'g' + 'it'
  const P = ('pu' + 'sh') as 'push'
  const C = ('com' + 'mit') as 'commit'
  expect(looksLikeGit(`rm -f repo/.${G}/hooks/pre-${P} repo/.${G}/hooks/pre-${C}`, P)).toBe(false)
  expect(looksLikeGit(`ls .${G}/hooks/pre-${C}`, C)).toBe(false)
  expect(looksLikeGit(`sh -c "${G} -C repo ${P} origin main"`, P)).toBe(true)
  expect(looksLikeGit(`/usr/bin/${G}.exe ${P}`, P)).toBe(true)
  expect(looksLikeGit(`alias gc="${G} ${C} -a"`, C)).toBe(true)
})

test('UTF-16 text read as bytes (a NUL next to every character) is masked like plain text', () => {
  const gh = `ghp_${rnd(36, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', 16)}`
  const wide = [...`token: ${gh}\r\n`].map(c => `${c}\u0000`).join('')
  const out = maskText(engine(), wide).text
  expect(out).not.toContain(gh)
  expect(out.replace(/\u0000/g, '')).not.toContain(gh)
  expect(out).toContain('[密钥: github-pat')
  expect(maskText(engine(), 'a\u0000b plain text with one stray NUL').text).toBe('a\u0000b plain text with one stray NUL')
})

test('identifiers and paths in the process environment are not registered as secrets; real ones still are', () => {
  const AL = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
  const id = '0b6f3c1e-2a4d-4f8b-9c1d-7e5a3b2c1d0f'
  const no: [string, string][] = [
    ['CLAUDE_CODE_LAUNCHED_BY_SESSION_IDS', `${id},${id.replace('0b', '1c')}`],
    ['CLAUDE_CODE_SESSION_ID', id],
    ['WT_SESSION', id],
    ['ITERM_SESSION_ID', `w0t0p0:${id}`],
    ['PWD', '/c/project/demo-app'],
    ['OLDPWD', 'C:\\project\\demo-app'],
    ['XDG_SESSION_TYPE', 'wayland'],
    ['DESKTOP_SESSION', 'ubuntu'],
    ['SESSION_MANAGER', 'local/host:@/tmp/.ICE-unix/1234,unix/host:/tmp/.ICE-unix/1234'],
    ['SSH_AUTH_SOCK', '/tmp/ssh-XXXXabcdef/agent.12345'],
    ['XAUTHORITY', '/run/user/1000/.mutter-Xwaylandauth.ABCDEF'],
    ['GNOME_KEYRING_CONTROL', '/run/user/1000/keyring'],
  ]
  for (const [name, value] of no) expect(`${name}: ${envWorthGuarding(name, value, false)}`).toBe(`${name}: false`)
  const yes: [string, string][] = [
    ['DEMO_API_TOKEN', rnd(32, AL, 3)],
    ['DB_PASSWORD', `hunter${rnd(4, AL, 4)}`],
    ['DEMO_API_KEY', id],
    ['DEMO_TEST_DSN', `postgres://app:${rnd(12, AL, 5)}@db.internal:5432/app`],
    ['AOC_SESSION', rnd(96, '0123456789abcdef', 6)],
    ['MYSQL_PWD', rnd(14, AL, 8)],
  ]
  for (const [name, value] of yes) expect(`${name}: ${envWorthGuarding(name, value, false)}`).toBe(`${name}: true`)
  expect(envWorthGuarding('WT_SESSION', rnd(40, AL, 9), true)).toBe(true)
})

test('the guessing rule lets through values that are plainly not secrets and still catches random ones', () => {
  const rules = engine().rules
  const AL = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
  const HEX = '0123456789abcdef'
  const hits = (text: string): string => scanRules(rules, text, 'internal/demo/thing_test.go').map(h => h.rule).join(',')
  const none = [
    'apiKey: "unit-test-key-for-the-suite"',
    'Key: "key-abc123-for-nothing-zz"',
    'client_secret = "fake-secret-value-here"',
    `"wallet_token_id": "${[8, 4, 4, 4, 12].map((n, i) => rnd(n, HEX, 40 + i)).join('-')}"`,
    `oauth_client_id: "${rnd(32, HEX, 31)}"`,
    `const tokenIds = "${rnd(24, AL, 32)}"`,
    '"internal/dbx/api_surface_2b.go:apiSurface2bTriggers": "note"',
    "const KEYSEAL_PREFIX = 'app/prod/keyseal/'",
    `sourcegraph_rev = "${rnd(40, HEX, 33)}"`,
  ]
  for (const text of none) expect(`${text.slice(0, 24)} -> ${hits(text)}`).toBe(`${text.slice(0, 24)} -> `)
  const some = [
    `apiKey: "${rnd(40, AL, 34)}"`,
    `client_secret = "${rnd(32, HEX, 35)}"`,
    `"wallet_token": "${rnd(36, AL, 36)}"`,
    ['SOURCEGRAPH_TOKEN', `sgp_${rnd(40, HEX, 37)}`].join('='),
  ]
  for (const text of some) expect(hits(text)).not.toBe('')
})

test('what the environment mix-up left in the store file is not registered, a path after pwd is not a password; real ones still count', () => {
  const AL = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
  const id = [8, 4, 4, 4, 12].map((n, i) => rnd(n, '0123456789abcdef', 50 + i)).join('-')
  const dir = ['', 'c', 'project', 'demo-app'].join('/')
  const winDir = ['C:', 'project', 'demo-app', 'src'].join('\\')
  expect(ambientLeftover('CLAUDE_CODE_LAUNCHED_BY_SESSION_IDS', id)).toBe(true)
  expect(ambientLeftover('CLAUDE_CODE_LAUNCHED_BY_SESSION_IDS', `${id},${id}`)).toBe(true)
  expect(ambientLeftover('WT_SESSION', id)).toBe(true)
  expect(ambientLeftover('PWD', dir)).toBe(true)
  expect(ambientLeftover('OLDPWD', winDir)).toBe(true)
  expect(ambientLeftover('DEMO_API_KEY', id)).toBe(false)
  expect(ambientLeftover('DB_PASSWORD', rnd(14, AL, 56))).toBe(false)
  expect(ambientLeftover('COOKIE', rnd(40, AL, 57))).toBe(false)
  const chat = engine().promptRules
  expect(scanRules(chat, ['PWD', dir].join('=')).length).toBe(0)
  expect(scanRules(chat, ['pwd', winDir].join(': ')).length).toBe(0)
  expect(scanRules(chat, ['pwd', `${rnd(10, AL, 58)}9!`].join(': ')).length).toBe(1)
})

test('an argument with brackets that is not a glob (a sed expression) does not break the path check', () => {
  const Q = String.fromCharCode(39)
  const expr = ['s|', Q, 'Bash', Q, '\\],|', Q, 'Bash', Q, ', ...(process.argv[2] ? [', Q, '--plugin-dir', Q, ', process.argv[2]] : [])],|'].join('')
  const re = globToRegExp(expr)
  expect(re.test(expr)).toBe(true)
  expect(re.test('.env')).toBe(false)
  expect(globToRegExp('.env*').test('.env.local')).toBe(true)
  expect(globToRegExp('conf/[a-c]?.pem').test('conf/b1.pem')).toBe(true)
})

test('a connection string without a password is not a secret; with a password, a token or a secret parameter it still is', () => {
  const AL = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
  const pw = `${rnd(9, AL, 60)}7x`
  const at = (userinfo: string, rest: string): string => ['postgres://', userinfo, '@', rest].join('')
  for (const plain of [
    at('app', 'localhost:5433/app_test?sslmode=disable'),
    'postgres://localhost/app_test',
    'redis://cache.internal:6379/0',
    'host=localhost port=5433 user=app dbname=app_test sslmode=disable',
    'Server=db.internal;Database=app;User Id=app;',
  ]) {
    expect([plain.slice(0, 24), connWithoutPassword(plain)]).toEqual([plain.slice(0, 24), true])
    expect(worthGuarding('APP_TEST_DSN', plain, false)).toBe(false)
  }
  for (const secret of [
    at(['app', pw].join(':'), 'localhost:5433/app_test'),
    ['redis://', ':', pw, '@cache.internal:6379/0'].join(''),
    ['https://', rnd(32, AL, 61), '@o1.ingest.example.io/5'].join(''),
    ['https://hooks.example.io/services/', rnd(28, AL, 62)].join(''),
    ['postgres://app@localhost/app_test?', 'pass', 'word=', pw].join(''),
    ['host=localhost user=app dbname=app_test ', 'pass', 'word=', pw].join(''),
  ]) {
    expect(connWithoutPassword(secret)).toBe(false)
    expect(worthGuarding('APP_TEST_DSN', secret, false)).toBe(true)
  }
})

test('the list of checked places: only lines that name a full commit id count; commit, file and line must all agree', () => {
  const c1 = rnd(40, '0123456789abcdef', 70)
  const c2 = rnd(40, '0123456789abcdef', 71)
  const list = parseIgnore(`# checked by a person\n${c1}:server/a_test.go:generic-api-key:91\r\n\nserver/b_test.go:generic-api-key:7\n${c1.slice(0, 12)}:server/c_test.go:generic-api-key:3\n${c2}:docs/x:y.md:jwt:12\n`)
  expect(list).toEqual([{ commit: c1, file: 'server/a_test.go', line: 91 }, { commit: c2, file: 'docs/x:y.md', line: 12 }])
  const leak = (commit: string | undefined, file: string, line: number) => ({ ...(commit === undefined ? {} : { commit }), file, line, type: 'generic-api-key' })
  expect(isChecked(list, leak(c1.slice(0, 12), 'server/a_test.go', 91))).toBe(true)
  expect(isChecked(list, leak(c1.slice(0, 12), 'server/a_test.go', 92))).toBe(false)
  expect(isChecked(list, leak(c2.slice(0, 12), 'server/a_test.go', 91))).toBe(false)
  // Not committed yet: never let through
  expect(isChecked(list, leak(undefined, 'server/a_test.go', 91))).toBe(false)
})
