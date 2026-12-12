// Take over the project's git checks: get the gitleaks program ready, and wire this project's pre-commit and pre-push hooks to it.
// Once wired, a person typing git commit / git push in the terminal is also scanned (the plugin's own blocking only covers commands Claude runs).
// Fully automatic: runs once at session start, touches nothing that is already wired; the project's original hooks still run (after the scan).
// No network: the gitleaks release package ships inside the plugin's vendor/gitleaks/, and on first use is unpacked to one global place (~/.secretguard/bin/), shared by all projects.
// Disable: write "gitHooks": false in .secretguard.json at the project root; at the next session start it is restored as it was.
//
// Where to wire in depends on whose the project's git hooks directory currently is:
//   direct   the project's own .git/hooks (nobody changed the hooks directory): put pre-commit and pre-push in it; existing ones are renamed and kept, and still run
//   chained  the hooks directory was moved elsewhere (global setting), but the scripts there go on to run the same-named scripts in .git/hooks: put them in .git/hooks all the same
//   shimmed  the hooks directory was moved elsewhere and does not chain back (husky and the like): lay a layer in .git/secretguard/hooks and point this repo's hooks directory to it,
//            each script laid forwards as is to the same-named script in the original directory, and only pre-commit and pre-push scan first
import { pathKey, slash } from './paths'
import { allowSources } from './state'
import type { E$, State } from './state'

export const GITLEAKS_VERSION = '8.30.1'

// Release packages for each platform shipped in the plugin (under vendor/gitleaks/) and their SHA-256 (per the official release page's gitleaks_8.30.1_checksums.txt)
const PACKS: Record<string, { file: string; sha256: string }> = {
  'windows-x64': { file: 'gitleaks_8.30.1_windows_x64.zip', sha256: 'd29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e' },
  'windows-arm64': { file: 'gitleaks_8.30.1_windows_arm64.zip', sha256: 'b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f' },
  'windows-x32': { file: 'gitleaks_8.30.1_windows_x32.zip', sha256: '190ad53db301eec3e90afe3a1a75270768b8ebf89e731345e19421c32c1ae1a1' },
  'darwin-arm64': { file: 'gitleaks_8.30.1_darwin_arm64.tar.gz', sha256: 'b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5' },
  'darwin-x64': { file: 'gitleaks_8.30.1_darwin_x64.tar.gz', sha256: 'dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709' },
  'linux-x64': { file: 'gitleaks_8.30.1_linux_x64.tar.gz', sha256: '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb' },
  'linux-arm64': { file: 'gitleaks_8.30.1_linux_arm64.tar.gz', sha256: 'e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080' },
}

// Every script we place has this marker; it tells "ours" from "someone else's"
const MARK = 'secretguard-managed'
const SCANNED = ['pre-commit', 'pre-push']
// Hook script names git recognizes (when shimming, only scripts with these names in the original directory are forwarded)
const GIT_HOOKS = new Set([
  'applypatch-msg', 'pre-applypatch', 'post-applypatch', 'pre-commit', 'pre-merge-commit', 'prepare-commit-msg', 'commit-msg',
  'post-commit', 'pre-rebase', 'post-checkout', 'post-merge', 'pre-push', 'pre-receive', 'update', 'proc-receive', 'post-receive',
  'post-update', 'reference-transaction', 'push-to-checkout', 'pre-auto-gc', 'post-rewrite', 'sendemail-validate',
  'fsmonitor-watchman', 'p4-changelist', 'p4-prepare-changelist', 'p4-post-changelist', 'p4-pre-submit', 'post-index-change',
])

export type Takeover = {
  // off: turned off in project config; not-git: not a git repo; ok: wired; failed: not wired (reason in problems)
  state: 'off' | 'not-git' | 'ok' | 'failed'
  // What was done this time (empty means it was already fine, no need to notify)
  did: string[]
  problems: string[]
  // Where it is wired (for the self-check report)
  how: string
}

async function git($: E$, cwd: string, args: string[]): Promise<{ code: number; out: string }> {
  try {
    const r = await $.process.run(['git', ...args], { cwd, timeoutMs: 10000 })
    return { code: r.exitCode, out: r.stdout.trim() }
  } catch {
    return { code: -1, out: '' }
  }
}

async function read($: E$, path: string): Promise<string | undefined> {
  try {
    if (!(await $.fs.exists(path))) return undefined
    return await $.fs.read(path)
  } catch {
    return undefined
  }
}

// Write only if the content differs; on non-Windows the script needs the executable bit. Returns whether it wrote this time
async function put($: E$, path: string, text: string, isScript: boolean, win: boolean): Promise<boolean> {
  if ((await read($, path)) === text) return false
  await $.fs.write(path, text)
  if (isScript && !win) await $.process.run(['chmod', '+x', path], { timeoutMs: 5000 })
  return true
}

async function drop($: E$, path: string): Promise<void> {
  try {
    if (await $.fs.exists(path)) await $.fs.remove(path)
  } catch {
    // If it cannot be deleted, leave it: a script with the marker left behind only costs one extra scan
  }
}

// Which package this machine should use: system-chip
async function packKey($: E$, win: boolean): Promise<string> {
  let platform: string | undefined
  try {
    platform = (await $.session.info()).platform
  } catch {
    platform = undefined
  }
  if (platform === 'windows' || ((platform === undefined || platform === 'unknown') && win)) {
    const arch = ((await $.env.get('PROCESSOR_ARCHITEW6432')) ?? (await $.env.get('PROCESSOR_ARCHITECTURE')) ?? 'AMD64').toUpperCase()
    return `windows-${arch === 'ARM64' ? 'arm64' : arch === 'X86' ? 'x32' : 'x64'}`
  }
  let os = platform === 'macos' ? 'darwin' : platform === 'linux' || platform === 'wsl' ? 'linux' : ''
  let arch = ''
  try {
    const r = await $.process.run(['uname', '-sm'], { timeoutMs: 5000 })
    const [sys = '', machine = ''] = r.stdout.trim().split(/\s+/)
    if (os === '') os = /darwin/i.test(sys) ? 'darwin' : /linux/i.test(sys) ? 'linux' : ''
    arch = /^(x86_64|amd64)$/i.test(machine) ? 'x64' : /^(arm64|aarch64)$/i.test(machine) ? 'arm64' : machine.toLowerCase()
  } catch {
    // If it cannot be determined, it cannot be recognized
  }
  return `${os}-${arch}`
}

export async function gitleaksPath($: E$, st: State): Promise<string> {
  const home = (await $.env.get('SECRETGUARD_HOME')) ?? `${st.home}/.secretguard`
  return `${slash(home).replace(/\/+$/, '')}/bin/gitleaks-${GITLEAKS_VERSION}${st.win ? '.exe' : ''}`
}

// Install the program if missing: unpack from the package shipped in the plugin. Verify the checksum before installing (done in the script)
async function ensureGitleaks($: E$, st: State, sh: string, did: string[], problems: string[]): Promise<string | undefined> {
  const bin = await gitleaksPath($, st)
  if (await $.fs.exists(bin)) return bin
  if (st.home === '' && (await $.env.get('SECRETGUARD_HOME')) === undefined) {
    problems.push('找不到用户目录，gitleaks 没地方放')
    return undefined
  }
  const key = await packKey($, st.win)
  const pack = PACKS[key]
  if (pack === undefined) {
    problems.push(`mod 里没带这个平台（${key === '-' ? '认不出' : key}）的 gitleaks 包；把 ${GITLEAKS_VERSION} 版的 gitleaks 程序自己放到 ${bin} 就行`)
    return undefined
  }
  const root = slash($.plugin.root)
  const src = `${root}/vendor/gitleaks/${pack.file}`
  try {
    const r = await $.process.run([sh, `${root}/scripts/install-gitleaks.sh`, src, pack.sha256, bin], { timeoutMs: 420000 })
    if (r.exitCode !== 0) {
      const why = r.stderr.trim().split('\n').pop() ?? ''
      problems.push(`gitleaks 没装上：${why === '' ? `安装脚本退出码 ${r.exitCode}` : why.slice(0, 200)}`)
      return undefined
    }
  } catch (err) {
    problems.push(`gitleaks 没装上：安装脚本没跑起来（${(err as Error).name}）`)
    return undefined
  }
  did.push(`装好了 gitleaks ${GITLEAKS_VERSION}`)
  return bin
}

// Rules file for gitleaks: its built-in default rules + the plugin's supplementary rules + the project's own added rules + allowlisted paths.
// Remove the sections of the plugin's rules file that are "only for the plugin" (using syntax gitleaks cannot read).
export function gitleaksConfig(tomls: string[], allow: string[]): string {
  const body = tomls
    .map(t => t.replace(/^# >>> plugin-only[\s\S]*?^# <<<.*$/gm, '').replace(/^title\s*=.*$/gm, '').replace(/^\[extend\][\s\S]*?(?=^\[|(?![\s\S]))/gm, '').trim())
    .filter(t => t !== '')
    .join('\n\n')
  const lit = (s: string): string => (s.includes("'''") ? JSON.stringify(s) : `'''${s}'''`)
  return [
    '# secretguard 生成的，每次打开 Claude Code 会重写，别手改。要加规则或放行路径，改项目根的 .secretguard.json。',
    'title = "secretguard"',
    '',
    '[extend]',
    'useDefault = true',
    '',
    body,
    '',
    '[[allowlists]]',
    'description = "带词的标识符（驼峰或下划线拼的词，最多带两位数字），不是密钥"',
    'targetRules = ["generic-api-key"]',
    'regexes = [',
    "    '''^[a-z]+(?:[A-Z][a-z]+)+(?:[Vv]?[0-9]{1,2})?$''',",
    "    '''^[a-z]+(?:_[a-z]+)+(?:_?[a-z]?[0-9]{1,2}[a-z]{0,3})?$''',",
    ']',
    '',
    '[[allowlists]]',
    'description = "放行的路径：测试数据目录、.example 文件、项目 .secretguard.json 里 allowPaths 列的"',
    'paths = [',
    ...allow.map(s => `    ${lit(s)},`),
    ']',
    '',
  ].join('\n')
}

const shq = (s: string): string => `'${s.replace(/'/g, `'\\''`)}'`

// The script that does the real work: every pre-commit / pre-push forwards to it
export function hookScript(gitleaks: string, config: string, prevDir: string): string {
  return `#!/bin/sh
# ${MARK}：secretguard 生成的，每次打开 Claude Code 会重写，别手改。
# 做的事：提交前扫暂存区、推送前扫远端还没有的提交（用 gitleaks ${GITLEAKS_VERSION}），扫到密钥就拦；没扫到就接着跑项目原来的检查。
# 停用：项目根 .secretguard.json 里写 "gitHooks": false，再打开一次 Claude Code。
GL=${shq(gitleaks)}
CFG=${shq(config)}
PREV=${shq(prevDir)}
name=$1
shift

say() { printf '%s\\n' "secretguard：$1" >&2; }

# gitleaks 报的每一处只留「文件:行号:类型」（推送时前面带提交号）。值它已经遮了，这里连遮过的那行也不打。
places() {
  awk '
    /^RuleID:/ { r = $2 }
    /^File:/ { f = $0; sub(/^File:[ \\t]+/, "", f) }
    /^Line:/ { l = $2 }
    /^Commit:/ { c = substr($2, 1, 12) " " }
    /^Fingerprint:/ { printf "  %s%s:%s:%s\\n", c, f, l, r; c = "" }
  '
}

# 扫一次。返回 0：干净；返回 9：有密钥（位置已打出）。程序没有、没跑成：不放行。
scan() {
  if [ ! -x "$GL" ]; then
    say "找不到 gitleaks 程序，没法扫，这次没放行。打开一次 Claude Code 会自动装回来。"
    exit 1
  fi
  out=$("$GL" git "$@" --config "$CFG" --redact --no-banner --no-color --verbose --log-level error --exit-code 9 2>&1)
  code=$?
  if [ "$code" -eq 9 ]; then
    printf '%s\\n' "$out" | places >&2
    return 9
  fi
  if [ "$code" -ne 0 ]; then
    say "gitleaks 没跑成（退出码 $code），这次没放行。在 Claude Code 里跑 /secretguard doctor 看原因。"
    exit 1
  fi
  return 0
}

# UTF-16 编码的文本文件（Windows 命令行里用 > 写出来的常是这种）git 当二进制，上面那次扫不到里面的字：转成 UTF-8 单独扫。
# 用法：wide <对象：":路径" 或 "提交:路径"> <路径> <位置前缀>。返回 9：有密钥（位置已打出）。转不了、没跑成：不放行。
wide() {
  bom=$(git cat-file blob "$1" 2>/dev/null | head -c 2 | od -An -tx1 | tr -d ' \\n')
  case "$bom" in fffe | feff) ;; *) return 0 ;; esac
  tmp="$(dirname "$CFG")/wide.$$"
  rm -rf "$tmp"
  mkdir -p "$tmp/$(dirname "$2")"
  if ! git cat-file blob "$1" | iconv -f UTF-16 -t UTF-8 > "$tmp/$2" 2>/dev/null; then
    rm -rf "$tmp"
    say "$2 是 UTF-16 编码的文本，转不成 UTF-8（这台机器没有 iconv，或文件坏了），没法扫，这次没放行。"
    exit 1
  fi
  out=$(cd "$tmp" && "$GL" dir . --config "$CFG" --redact --no-banner --no-color --verbose --log-level error --exit-code 9 2>&1 </dev/null)
  code=$?
  rm -rf "$tmp"
  if [ "$code" -eq 9 ]; then
    printf '%s\\n' "$out" | awk -v f="$2" -v c="$3" '/^RuleID:/ { r = $2 } /^Line:/ { l = $2 } /^Fingerprint:/ { printf "  %s%s:%s:%s\\n", c, f, l, r }' >&2
    return 9
  fi
  if [ "$code" -ne 0 ]; then
    say "gitleaks 没跑成（退出码 $code），这次没放行。在 Claude Code 里跑 /secretguard doctor 看原因。"
    exit 1
  fi
  return 0
}

input=''
case "$name" in
pre-commit)
  found=0
  scan --pre-commit --staged
  [ $? -eq 9 ] && found=9
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    wide ":$p" "$p" ""
    [ $? -eq 9 ] && found=9
  done <<SECRETGUARD_WIDE
$(git -c core.quotePath=false diff --cached --no-renames --numstat --diff-filter=AM | awk -F'\\t' '$1 == "-" && $2 == "-" { print $3 }')
SECRETGUARD_WIDE
  if [ "$found" -eq 9 ]; then
    say "暂存的改动里有密钥，这次没提交。上面是位置（文件:行号:类型）。把值从文件里拿掉（改成读环境变量或密钥文件），重新 git add 后再提交。确实不是密钥的（测试数据、示例），把路径加进项目根 .secretguard.json 的 allowPaths。"
    exit 1
  fi
  ;;
pre-push)
  input=$(cat)
  bad=0
  while read -r lref lsha rref rsha; do
    case "$lsha" in '' | *[!0-9a-f]*) continue ;; esac
    # 全是 0：删远端分支，没有要推的提交
    case "$lsha" in *[!0]*) ;; *) continue ;; esac
    # 远端已有这个分支、本机也有它那头的提交：只扫新增的；不然扫「哪个远端都还没有的」
    range="$lsha --not --remotes"
    case "$rsha" in *[!0]*) git cat-file -e "$rsha^{commit}" 2>/dev/null && range="$rsha..$lsha" ;; esac
    scan --log-opts="$range"
    [ $? -eq 9 ] && bad=1
    while read -r c p; do
      [ -n "$p" ] || continue
      wide "$c:$p" "$p" "$(printf '%.12s' "$c") "
      [ $? -eq 9 ] && bad=1
    done <<SECRETGUARD_WIDE
$(git -c core.quotePath=false log --format='%H' --no-renames --numstat --diff-filter=AM $range | awk -F'\\t' 'NF == 1 && length($1) >= 40 { c = $1 } NF == 3 && $1 == "-" && $2 == "-" { print c " " $3 }')
SECRETGUARD_WIDE
  done <<SECRETGUARD_EOF
$input
SECRETGUARD_EOF
  if [ "$bad" -eq 1 ]; then
    say "要推的提交里有密钥，这次没推。上面是位置（提交号 文件:行号:类型）。这些值已经在本地提交历史里了：光删掉文件里的值不够，要把那个提交改掉（git commit --amend 或 git rebase -i）再推；值也该当作已经泄露、换掉。核过确实不是密钥的：在项目根的 .gitleaksignore 里一处写一行「完整提交号:文件:类型:行号」。"
    exit 1
  fi
  ;;
esac

# 接着跑项目原来的检查
if [ -n "$PREV" ]; then
  next="$PREV/$name"
else
  next="$(dirname "$0")/../hooks/$name.pre-secretguard"
fi
if [ -f "$next" ] && [ -x "$next" ]; then
  if [ "$name" = pre-push ]; then
    printf '%s\\n' "$input" | "$next" "$@"
  else
    "$next" "$@"
  fi
  exit $?
fi
exit 0
`
}

const entry = (name: string): string =>
  `#!/bin/sh\n# ${MARK}：secretguard 接上的密钥扫描。停用：项目根 .secretguard.json 里写 "gitHooks": false，再打开一次 Claude Code。\nexec sh "$(git rev-parse --git-common-dir)/secretguard/hook.sh" ${name} "$@"\n`

const forward = (prevDir: string, name: string): string =>
  `#!/bin/sh\n# ${MARK}：原样转给原来的检查目录\n[ -x ${shq(`${prevDir}/${name}`)} ] || exit 0\nexec ${shq(`${prevDir}/${name}`)} "$@"\n`

// Whether a hooks directory elsewhere goes on to run the same-named scripts in .git/hooks: both scripts (and the same-directory files they reference) must show it
async function chainsBack($: E$, dir: string): Promise<boolean> {
  for (const name of SCANNED) {
    let text = await read($, `${dir}/${name}`)
    if (text === undefined) return false
    for (const m of text.match(/[\w.-]+\.(?:sh|bash)\b/g) ?? []) text += `\n${(await read($, `${dir}/${m}`)) ?? ''}`
    if (!/git-common-dir|--git-dir|\$\{?GIT_DIR|\.git\/hooks/.test(text) || !/hooks\//.test(text)) return false
  }
  return true
}

// Place directly into .git/hooks: if someone else's script was there, rename and keep it (run it after the scan)
async function plant($: E$, hooks: string, win: boolean): Promise<boolean> {
  let changed = false
  for (const name of SCANNED) {
    const path = `${hooks}/${name}`
    const cur = await read($, path)
    if (cur === entry(name)) continue
    if (cur !== undefined && !cur.includes(MARK)) {
      await drop($, `${path}.pre-secretguard`)
      await $.fs.rename(path, `${path}.pre-secretguard`)
    }
    await put($, path, entry(name), true, win)
    changed = true
  }
  return changed
}

// Remove the two directly placed ones, and rename the originals back
async function unplant($: E$, hooks: string): Promise<boolean> {
  let changed = false
  for (const name of SCANNED) {
    const path = `${hooks}/${name}`
    const cur = await read($, path)
    if (cur !== undefined && cur.includes(MARK)) {
      await drop($, path)
      changed = true
    }
    if ((await read($, path)) === undefined && (await $.fs.exists(`${path}.pre-secretguard`))) {
      await $.fs.rename(`${path}.pre-secretguard`, path)
      changed = true
    }
  }
  return changed
}

// Remove the laid layer: restore this repo's hooks directory setting as it was
async function unshim($: E$, root: string, dir: string, ours: string, win: boolean): Promise<boolean> {
  const local = (await git($, root, ['config', '--local', '--get', 'core.hooksPath'])).out
  if (local === '' || pathKey(slash(local), win) !== pathKey(ours, win)) return false
  const before = await read($, `${dir}/prev-local-hooks-path`)
  if (before !== undefined && before.trim() !== '') await git($, root, ['config', '--local', 'core.hooksPath', before.trim()])
  else await git($, root, ['config', '--local', '--unset', 'core.hooksPath'])
  await drop($, `${dir}/prev-local-hooks-path`)
  await drop($, `${dir}/prev-hooks-dir`)
  return true
}

type Where = { common: string; hooks: string; effective: string; dir: string; ours: string }

async function locate($: E$, st: State): Promise<Where | undefined> {
  const abs = (p: string): string => (/^([A-Za-z]:)?[\\/]/.test(p) ? slash(p) : `${st.root}/${slash(p)}`).replace(/\/+$/, '')
  const inside = await git($, st.root, ['rev-parse', '--is-inside-work-tree'])
  if (inside.code !== 0 || inside.out !== 'true') return undefined
  const common = await git($, st.root, ['rev-parse', '--git-common-dir'])
  if (common.code !== 0 || common.out === '') return undefined
  const c = abs(common.out)
  // Which hooks directory applies when a person types git: read by setting source one by one (system, global, local, worktree; later overrides earlier); if unset, it is .git/hooks.
  // Do not ask git "which one is in effect now": the git process started by Claude Code has the hooks directory overridden to the null device by an environment variable (observed), so the answer is not the one a person typing would get.
  const scopes = await git($, st.root, ['config', '--show-scope', '--type=path', '--get-all', 'core.hooksPath'])
  let set = ''
  for (const line of scopes.out.split('\n')) {
    const m = /^(system|global|local|worktree)\t(.+)$/.exec(line.trim())
    if (m !== null) set = m[2] ?? ''
  }
  return { common: c, hooks: `${c}/hooks`, effective: set === '' ? `${c}/hooks` : abs(set.replace(/^~(?=\/)/, st.home)), dir: `${c}/secretguard`, ours: `${c}/secretguard/hooks` }
}

export type TakeoverInput = { gitHooks: boolean; allowPaths: string[]; rules: string[] }

// Runs at session start: wire what should be wired, leave the already-good alone; restore as it was where project config turned it off.
export async function takeover($: E$, st: State, sh: string, cfg: TakeoverInput): Promise<Takeover> {
  const did: string[] = []
  const problems: string[] = []
  const at = await locate($, st)
  if (at === undefined) return { state: 'not-git', did, problems, how: '' }
  const same = (a: string, b: string): boolean => pathKey(a, st.win) === pathKey(b, st.win)

  if (!cfg.gitHooks) {
    const a = await unshim($, st.root, at.dir, at.ours, st.win)
    const b = await unplant($, at.hooks)
    if (a || b) did.push('按项目配置（gitHooks: false）把提交前、推送前的密钥扫描撤掉了，项目原来的检查已退回原样')
    return { state: 'off', did, problems, how: '' }
  }

  const bin = await ensureGitleaks($, st, sh, did, problems)
  if (bin === undefined) return { state: 'failed', did, problems, how: '' }

  // Rules file
  const tomls = [await $.fs.read(`${slash($.plugin.root)}/rules/secretguard.toml`)]
  for (const extra of cfg.rules) {
    const text = await read($, /^([A-Za-z]:)?[\\/]/.test(extra) ? slash(extra) : `${st.root}/${slash(extra)}`)
    if (text !== undefined) tomls.push(text)
  }
  const config = `${at.dir}/gitleaks.toml`
  await put($, config, gitleaksConfig(tomls, allowSources(cfg.allowPaths)), false, st.win)

  // Where it is wired
  let how: string
  let prevDir = ''
  if (same(at.effective, at.hooks)) {
    how = '直接接在项目的 .git/hooks'
    if (await plant($, at.hooks, st.win)) did.push('接上了这个项目的提交前、推送前检查')
  } else if (!same(at.effective, at.ours) && (await chainsBack($, at.effective))) {
    how = `接在项目的 .git/hooks，由 ${at.effective} 里的检查串过来`
    if (await plant($, at.hooks, st.win)) did.push('接上了这个项目的提交前、推送前检查')
  } else {
    // Shim a layer
    if (same(at.effective, at.ours)) prevDir = ((await read($, `${at.dir}/prev-hooks-dir`)) ?? '').trim()
    else {
      prevDir = at.effective
      const local = (await git($, st.root, ['config', '--local', '--get', 'core.hooksPath'])).out
      await put($, `${at.dir}/prev-local-hooks-path`, local, false, st.win)
      await put($, `${at.dir}/prev-hooks-dir`, prevDir, false, st.win)
    }
    how = `垫在 ${prevDir} 前面（这个项目的检查目录原来指向那里，原来的检查照旧跑）`
    const want = new Map<string, string>()
    for (const name of SCANNED) want.set(name, entry(name))
    try {
      for (const e of prevDir === '' ? [] : await $.fs.list(prevDir)) {
        if (e.kind === 'file' && GIT_HOOKS.has(e.name) && !want.has(e.name)) want.set(e.name, forward(prevDir, e.name))
      }
    } catch {
      // The original directory is gone: keep only our own two
    }
    let changed = false
    for (const [name, text] of want) if (await put($, `${at.ours}/${name}`, text, true, st.win)) changed = true
    try {
      for (const e of await $.fs.list(at.ours)) if (e.kind === 'file' && !want.has(e.name)) await drop($, `${at.ours}/${e.name}`)
    } catch {
      // A just-created directory that cannot be listed does not matter
    }
    if (!same(at.effective, at.ours)) {
      const set = await git($, st.root, ['config', '--local', 'core.hooksPath', at.ours])
      if (set.code !== 0) {
        problems.push('这个项目的检查目录指向别处，改不了本仓库的 git 设置，没接上')
        return { state: 'failed', did, problems, how: '' }
      }
      changed = true
    }
    if (changed) did.push('接上了这个项目的提交前、推送前检查')
  }
  if (await put($, `${at.dir}/hook.sh`, hookScript(bin, config, prevDir), true, st.win)) {
    if (!did.some(d => d.startsWith('接上了'))) did.push('更新了提交前、推送前的检查脚本')
  }
  return { state: 'ok', did, problems, how }
}

// Look only, change nothing: whether it is wired now (for the self-check report)
export async function takeoverStatus($: E$, st: State, gitHooks: boolean): Promise<{ lines: string[]; problems: string[] }> {
  const lines: string[] = []
  const problems: string[] = []
  const at = await locate($, st)
  if (at === undefined) return { lines, problems }
  if (!gitHooks) {
    lines.push('    人自己敲 git commit / git push 时：不扫（项目 .secretguard.json 里写了 "gitHooks": false）')
    return { lines, problems }
  }
  const bin = await gitleaksPath($, st)
  const hasBin = await $.fs.exists(bin)
  const runner = await read($, `${at.dir}/hook.sh`)
  const same = (a: string, b: string): boolean => pathKey(a, st.win) === pathKey(b, st.win)
  const planted = async (dir: string): Promise<boolean> => {
    for (const name of SCANNED) if (!((await read($, `${dir}/${name}`)) ?? '').includes(MARK)) return false
    return true
  }
  const wired =
    runner !== undefined &&
    (same(at.effective, at.ours)
      ? await planted(at.ours)
      : (await planted(at.hooks)) && (same(at.effective, at.hooks) || (await chainsBack($, at.effective))))
  if (hasBin && wired) lines.push(`    人自己敲 git commit / git push 时：也会扫（gitleaks ${GITLEAKS_VERSION}，已接上这个项目的提交前、推送前检查）`)
  else {
    problems.push(`这个项目的提交前、推送前检查还没接上密钥扫描（${!hasBin ? 'gitleaks 程序还没装好' : '检查脚本不在或被别的工具盖掉了'}）：人自己在终端敲 git commit / push 不会被扫。重开一次会话会自动再接`)
  }
  return { lines, problems }
}
