// Samples: ones that must be blocked (secrets in many formats, registered casual passwords, card numbers) and ones that must not (commit hashes, UUIDs, image encodings, test card numbers, ordinary code and chat).
// All fake secrets are assembled at run time from fixed seeds: no complete value appears in the repository, and every run produces the same values.
import { luhn } from '../src/card'
import { Registry } from '../src/registry'
import { loadRules } from '../src/rules'
import type { Engine } from '../src/detect'

import { gitleaksToml, promptToml, secretguardToml } from './rules.generated'

const LOWER = 'abcdefghijklmnopqrstuvwxyz'
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
const DIGIT = '0123456789'
const ALNUM = LOWER + UPPER + DIGIT
const HEX = '0123456789abcdef'
const B64 = `${ALNUM}+/`

// Pseudo-random string from a fixed seed
export function rnd(n: number, alphabet: string, seed: number): string {
  let x = seed * 2654435761 % 2147483647
  let out = ''
  for (let i = 0; i < n; i += 1) {
    x = (x * 48271) % 2147483647
    out += alphabet[x % alphabet.length]
  }
  return out
}

// Append a check digit to make a card number that passes Luhn (not any public test card number)
export function card(prefix: string): string {
  for (let d = 0; d < 10; d += 1) if (luhn(prefix + String(d))) return prefix + String(d)
  return prefix
}

let cached: { rules: Engine['rules']; promptRules: Engine['promptRules'] } | undefined

export function engine(known: Record<string, string> = {}): Engine {
  if (cached === undefined) {
    cached = { rules: loadRules(secretguardToml, loadRules(gitleaksToml)), promptRules: loadRules(promptToml) }
  }
  const registry = new Registry()
  for (const [name, value] of Object.entries(known)) registry.add(value, name)
  return { ...cached, registry, salt: 'test-salt', names: { has: () => true } }
}

// where: any = must be blocked at every entry point; prompt = blocked only in text the user typed (short spoken passwords); known = recognized only once registered
export type Must = { name: string; text: string; secret: string; where: 'any' | 'prompt' | 'known'; path?: string }

const m = (name: string, secret: string, wrap: (s: string) => string, where: Must['where'] = 'any', path?: string): Must =>
  path === undefined ? { name, text: wrap(secret), secret, where } : { name, text: wrap(secret), secret, where, path }

const pem = (label: string, seed: number): string =>
  `-----BEGIN ${label}-----\n${[0, 1, 2, 3, 4, 5].map(i => rnd(64, B64, seed + i)).join('\n')}\n-----END ${label}-----`

export const CASUAL = `hunter2${'go'}!`
export const CASUAL_QUOTED = `pa"ss w0rd${'!'}x`
export const KNOWN: Record<string, string> = { ADMIN_PASSWORD: CASUAL, LEGACY_PASSWORD: CASUAL_QUOTED }

export const MUST: Must[] = [
  m('AWS access key', `AKIA${rnd(16, `${UPPER}234567`, 1)}`, s => `export AWS_ACCESS_KEY_ID=${s}`),
  m('AWS secret key', rnd(40, B64, 2), s => `aws_secret_access_key = ${s}`),
  m('GitHub personal token', `ghp_${rnd(36, ALNUM, 3)}`, s => `remote: token ${s} used`),
  m('GitHub fine-grained token', `github_pat_${rnd(82, `${ALNUM}_`, 4)}`, s => `GH_TOKEN="${s}"`),
  m('GitHub OAuth token', `gho_${rnd(36, ALNUM, 5)}`, s => `oauth_token: ${s}`),
  m('GitLab personal token', `glpat-${rnd(20, ALNUM, 6)}`, s => `curl -H "PRIVATE-TOKEN: ${s}" https://gitlab.example.org/api/v4/projects`),
  m('Slack bot token', `xoxb-${rnd(12, DIGIT, 7)}-${rnd(13, DIGIT, 8)}-${rnd(24, ALNUM, 9)}`, s => `SLACK_BOT_TOKEN=${s}`),
  m('Slack webhook URL', `https://hooks.slack.com/services/T${rnd(10, UPPER + DIGIT, 10)}/B${rnd(10, UPPER + DIGIT, 11)}/${rnd(24, ALNUM, 12)}`, s => `webhook: ${s}`),
  m('Stripe key', `sk_live_${rnd(28, ALNUM, 13)}`, s => `stripe.api_key = "${s}"`),
  m('OpenAI key', `sk-${rnd(20, ALNUM, 14)}T3BlbkFJ${rnd(20, ALNUM, 15)}`, s => `OPENAI_API_KEY=${s}`),
  m('Anthropic key', `sk-ant-api03-${rnd(93, `${ALNUM}_-`, 16)}AA`, s => `x-api-key: ${s}`),
  m('Google API key', `AIza${rnd(35, `${ALNUM}_-`, 17)}`, s => `https://maps.googleapis.com/maps/api/js?key=${s}&v=3`),
  m('JWT', `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ${rnd(48, ALNUM, 18)}.${rnd(43, `${ALNUM}_-`, 19)}`, s => `Set-Cookie: session=${s}; HttpOnly`),
  m('RSA private key', pem('RSA PRIVATE KEY', 20), s => `$ cat deploy_key\n${s}\n`),
  m('OpenSSH private key', pem('OPENSSH PRIVATE KEY', 30), s => s),
  m('Private key in a service account JSON', pem('PRIVATE KEY', 40).replace(/\n/g, '\\n'), s => `{"type":"service_account","private_key":"${s}\\n","client_email":"x@y.iam.gserviceaccount.com"}`),
  m('npm token', `npm_${rnd(36, ALNUM, 50)}`, s => `//registry.npmjs.org/:_authToken=${s}`),
  m('PyPI token', `pypi-AgEIcHlwaS5vcmc${rnd(70, `${ALNUM}_-`, 51)}`, s => `password = ${s}`),
  m('SendGrid key', `SG.${rnd(22, ALNUM, 52)}.${rnd(43, ALNUM, 53)}`, s => `SENDGRID_API_KEY='${s}'`),
  m('HuggingFace token', `hf_${rnd(34, LOWER + UPPER, 54)}`, s => `huggingface-cli login --token ${s}`),
  m('DigitalOcean token', `dop_v1_${rnd(64, HEX, 55)}`, s => `doctl auth init -t ${s}`),
  m('Shopify token', `shpat_${rnd(32, HEX, 56)}`, s => `X-Shopify-Access-Token: ${s}`),
  m('Password in a database connection string', rnd(14, ALNUM, 57), s => `DATABASE_URL=postgres://app:${s}@db.internal:5432/app?sslmode=require`),
  m('Connection string password with symbols', `p${rnd(6, ALNUM, 58)}!x%23${rnd(4, ALNUM, 59)}`, s => `mysql://root:${s}@10.0.0.5:3306/shop`),
  m('Token in a git remote URL', rnd(26, ALNUM, 60), s => `origin\thttps://deploy:${s}@git.example.org/team/app.git (push)`),
  m('Token in a request header', rnd(40, ALNUM, 61), s => `> Authorization: Bearer ${s}\n> Accept: */*`),
  m('api_key in JSON', rnd(32, ALNUM, 62), s => `{"name":"prod","api_key":"${s}","region":"ap-southeast-1"}`),
  m('client_secret in YAML', rnd(32, ALNUM, 63), s => `oauth:\n  client_id: web\n  client_secret: ${s}\n`),
  m('Environment variable style, password with symbols', `Xk9#mQ2$${rnd(6, ALNUM, 64)}`, s => `"Env": ["MYSQL_ROOT_PASSWORD=${s}", "TZ=UTC"]`),
  m('Password in .netrc', `n${rnd(11, ALNUM, 65)}`, s => `machine api.example.org\n  login deploy\n  password ${s}`),
  m('Password stated in Chinese (8+ characters, also recognized in command output)', `Zx8#${rnd(6, ALNUM, 66)}`, s => `备注：后台密码：${s}，别外传`),
  m('Short password stated in Chinese in conversation', `Qw3r${'ty'}!9`.slice(0, 7), s => `数据库密码是 ${s}`, 'prompt'),
  m('Password stated in English in conversation', `Blue$ky${'42'}`, s => `the admin password is ${s}`, 'prompt'),
  m('token: xxx in conversation', `tk_${rnd(9, ALNUM, 67)}`, s => `用这个 token: ${s} 调一下接口`, 'prompt'),
  m('Registered casual password', CASUAL, s => `ssh 上去以后 sudo 的时候输 ${s} 就行`, 'known'),
  m('Base64 of a registered value', btoa(CASUAL), s => `Authorization: Basic ${s}`, 'known'),
  m('URL encoding of a registered value', encodeURIComponent(CASUAL_QUOTED), s => `GET /login?pw=${s} HTTP/1.1`, 'known'),
  m('JSON escaping of a registered value', JSON.stringify(CASUAL_QUOTED).slice(1, -1), s => `{"pw":"${s}"}`, 'known'),
  m('Visa card number', card('453914880343646'), s => `card_number=${s}`),
  m('Mastercard number (with spaces)', card('542523343010990').replace(/(\d{4})(?=\d)/g, '$1 '), s => `卡号 ${s} 扣款失败`),
  m('Amex card number (with hyphens)', card('37288912345678').replace(/^(\d{4})(\d{6})(\d{5})$/, '$1-$2-$3'), s => `amex: ${s}`),
  m('19-digit UnionPay card number', card('621483012345678901'), s => `pan=${s}&exp=1229`),
  m('14-digit Diners card number', card('3612345678901'), s => `diners ${s} 已冻结`),
  m('Card number followed by a security code', card('453914880343646'), s => `${s} 123 12/29`),
  m('Card number followed by a hyphen and Chinese text', card('542523343010990'), s => `卡号 ${s}-已挂失`),
]

// Must not be blocked: each one must pass through any entry point completely unchanged
// Build a long number that happens to pass the check digit: search upward from the seed and take the first one that passes
const lucky = (make: (i: number) => string): string => {
  for (let i = 0; i < 1000; i += 1) if (luhn(make(i))) return make(i)
  throw new Error('could not build one')
}
const pad = (n: number, w: number): string => String(n).padStart(w, '0')
// Identifiers made of words (not secrets). Written in parts and joined when used: written whole after "name: value", other scanning tools would take it for a secret
export const WORDY = [['allow', 'With', 'Limit2'], ['basic', 'Auth', 'Decision', 'V2'], ['user_', 'authorization_', '2fa'], ['refresh', 'Token', 'Rotation', 'V2'], ['customer_', 'billing_', 'address1']].map(p => p.join(''))

export const MUST_NOT: { name: string; text: string }[] = [
  // The group below are shapes that were wrongly masked in real use: long numbers and explanatory text in the user's own words
  { name: '17-digit timestamp in a task directory name', text: `看一下 .temp/${lucky(i => `20261129061823${pad(i, 3)}`)}-code 这个目录里的日志` },
  { name: '14-digit timestamp', text: `备份 ${lucky(i => `202611290618${pad(i, 2)}`)} 那一份还在吗` },
  { name: '16-digit timestamp plus a sequence number', text: `批次 ${lucky(i => `20261129061823${pad(i, 2)}`)} 跑完了` },
  { name: '12-digit business ID (starts with 5)', text: `订单号 ${card('50123456789')} 查不到` },
  { name: '13-digit business ID (starts with 4)', text: `ticket id ${card('412345678901')} 对应哪个用户` },
  { name: '14-digit business IDs (start with 6 or 5)', text: `orderID=${card('6212345678901')} refID=${card('5612345678901')}` },
  { name: '15-digit business IDs (start with 5 or 6)', text: `订单 ${card('62123456789012')} 和 ${card('58123456789012')} 状态不一致` },
  { name: '16-digit ID glued to letters or hyphens', text: `job-${card('453914880343646')} 和 ${card('542523343010990')}-code、task_${card('453914880343646')}、${card('621483012345678')}_v2` },
  { name: 'Long ID after a date and hyphen', text: `2026-11-29-${card('453914880343646')} 这个批次` },
  { name: 'Argument names in command usage text', text: '用法：node scripts/fix-order.mjs <refID> <orderID> [--check]' },
  { name: 'Explanatory text about auth', text: 'auth: 走对方的 basicAuth 接口，basicAuth:开启后每个请求都回调我们' },
  { name: 'Identifier after auth', text: `basicAuth:${WORDY[0]}，auth: ${WORDY[1]}，authMode: ${WORDY[2]}` },
  { name: 'Identifier after token / key', text: `token: ${WORDY[3]}\nkey: ${WORDY[4]}` },
  { name: 'Commit hash', text: `commit ${rnd(40, HEX, 101)}\nAuthor: dev <dev@example.org>` },
  { name: 'Short commit hash and a log line', text: `${rnd(9, HEX, 102)} TASK-160 临时库用完当场删` },
  { name: 'UUID', text: `request id 3f2b8c1e-9a4d-4e7f-b6a1-0c5d2e8f7a93 failed` },
  { name: 'SHA-256 digest', text: `sha256:${rnd(64, HEX, 103)}  dist/app.tar.gz` },
  { name: 'Image digest', text: `image: registry.example.org/app@sha256:${rnd(64, HEX, 104)}` },
  { name: 'Image encoding', text: `<img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==">` },
  { name: 'Integrity hash in a lock file', text: `"integrity": "sha512-${rnd(86, B64, 105)}=="` },
  { name: 'A line from go.sum', text: `github.com/pkg/errors v0.9.1 h1:${rnd(43, B64, 106)}=` },
  { name: 'Test card number 4242', text: 'use card 4242 4242 4242 4242 with any CVC' },
  { name: 'Test card number 4111', text: 'cardNumber: "4111111111111111"' },
  { name: 'Mastercard test card number', text: 'mastercard 5555555555554444 exp 12/34' },
  { name: '16-digit number that fails the check digit', text: 'order_no=4539148803436460' },
  { name: 'Millisecond timestamp', text: 'created_at: 1765512345678, updated_at: 1765512399999' },
  { name: 'Phone number and amount', text: '联系电话 13800138000，金额 1234567.89，流水号 202612120001234567' },
  { name: 'SSH public key', text: `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${rnd(42, ALNUM, 107)} dev@laptop` },
  { name: 'Certificate (public)', text: `-----BEGIN CERTIFICATE-----\n${rnd(64, B64, 108)}\n${rnd(64, B64, 109)}\n-----END CERTIFICATE-----` },
  { name: 'Example key from the AWS docs', text: `aws_access_key_id = ${['AKIA', 'IOSFODNN7', 'EXAMPLE'].join('')}` },
  { name: 'Code that reads environment variables', text: 'password = os.environ["DB_PASSWORD"]\ntoken = os.getenv("API_TOKEN", "")' },
  { name: 'Code that gets a token by calling a function', text: 'const token = await getAccessToken(user)\nconst apiKey = config.get("apiKey")' },
  { name: 'Type declaration', text: 'interface Login { username: string; password: string; token?: string }' },
  { name: 'Error message text', text: 'if (!apiKey) throw new Error("missing api key: set API_KEY first")' },
  { name: 'Config with variable placeholders', text: 'api_key: ${API_KEY}\npassword: "{{ vault_db_password }}"\nGITHUB_TOKEN=${{ secrets.GITHUB_TOKEN }}' },
  { name: 'Angle bracket placeholders', text: 'curl -H "Authorization: Bearer <your-token>" https://api.example.org\nexport API_TOKEN=<paste-here>' },
  { name: 'Already masked with asterisks', text: 'password: "********"\nDB_PASSWORD=xxxxxxxx' },
  { name: 'Example config with default passwords', text: 'POSTGRES_PASSWORD=changeme\nREDIS_PASSWORD=password' },
  { name: 'Connection string for a local dev database (password same as user name)', text: 'postgres://postgres:postgres@localhost:5432/app_dev' },
  { name: 'URLs without a password', text: 'https://api.example.org:8443/v1/users?page=2 and ssh://git@github.com/org/repo.git' },
  { name: 'Connection strings whose password is a placeholder', text: 'redis://default:<password>@cache.internal:6379 and amqp://user:$RABBIT_PASS@mq:5672' },
  { name: 'Path of a secret file', text: 'JWT_PRIVATE_KEY=/run/secrets/jwt.pem\nGOOGLE_API_KEY=C:\\keys\\google.json' },
  { name: 'Numeric config related to tokens', text: 'max_tokens: 4096\ntoken_count=12345\nTOKEN_TTL=3600\nMAX_TOKENS=200000' },
  { name: 'Ordinary fields with key in the name', text: '"primary_key": "id", "cache_key": "user:1234:profile", "keyboard": "us", "sort_key": "created_at"' },
  { name: 'Tokenizer name', text: '"tokenizer": "cl100k_base", "token_type": "Bearer"' },
  { name: 'Long function name and path', text: 'at handleUserAuthenticationTokenRefreshCallback (src/services/authentication/tokenRefreshService.ts:142:17)' },
  { name: 'Already a placeholder', text: '用 {{secret:GITHUB_TOKEN}} 推一下，输出是 [密钥: github-pat, a1b2c3]，卡是 [卡号: 尾号 6467]' },
  { name: 'Chat: asking about token expiry', text: '帮我看看登录接口为什么报 token 过期，是不是 refresh token 没续上' },
  { name: 'Chat: password rules', text: '密码是多少位才算安全？把 password 字段改成必填，最少 8 位' },
  { name: 'Chat: field description', text: '这个表的 key 是 userId，secret 字段存的是加密后的值，token: string 类型' },
  { name: 'Chat: password change requirement', text: '用户点「忘记密码」以后，密码重置邮件里的 token 有效期是 30 分钟' },
  { name: 'Ordinary code', text: 'for (const item of items) {\n  total += item.price * item.quantity\n}\nreturn { total, currency: "USD", items: items.length }' },
  { name: 'Ordinary log lines', text: '2026-12-12T04:37:00.123Z INFO  http: GET /api/v1/cards?page=1&size=20 200 12ms trace=7f3a9c2e1b4d5a60' },
  { name: 'Version numbers and package names', text: '"@anthropic-ai/sdk": "^0.52.0", "typescript": "5.9.3", "node": ">=22.12.0"' },
  // The ones below were found while counting false positives against real transcripts
  { name: 'Numbers separated by spaces (joined, they happen to look like a card number)', text: `lines: 38 1481 ${card('453914880343646').replace(/^(\d{4})(\d{2})(\d{4})(\d{6})$/, '$1 $2 $3 $4')} 38 1492` },
  { name: 'Long number after a decimal point', text: `rate | 6.${card('453914880343646')} | success` },
  { name: 'Phone number with a country code', text: `expect(sent['phone'], '+${card('628123456789')}')` },
  { name: 'Nanosecond time and size in a file listing', text: '2026-11-10 16:31:27.527996300 61 19-密钥按用途派生.log' },
  { name: 'Date inside Chinese explanatory text', text: '# 私有桶自己的一套密钥：2026-11-20 起不再要求（正式环境用 IAM 角色）' },
  { name: 'Request header name inside Chinese explanatory text', text: '请求头里的令牌：Authorization: Bearer xxx' },
  { name: 'Code expression that reads fields', text: 'ak, sk := cfg.S3.AccessKeyID, cfg.S3.SecretAccessKey\nif ak == "" { return errNoKey }' },
  { name: 'grep output with context', text: 'api_grants.go-221-\tcase APINone:\napi_grants.go-222-\t\tout = append(out, grant)' },
  { name: 'Test string with a port before the @ in a URL', text: 'host="evil.com" err=<nil> "https://app.example.com:443@evil.com/x"' },
  { name: 'Chinese explanation after an environment variable', text: 'WEBHOOK_SECRET=（没配置，留空就不验签）' },
  { name: 'File checksum output', text: `${rnd(32, HEX, 110)}  package.json\n${rnd(40, HEX, 111)}  pnpm-lock.yaml` },
]
