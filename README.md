# secretguard

English | [中文](README.zh-CN.md)

A Claude Code plugin that keeps secret values from reaching the model.

- **You paste a key or password into the chat.** Before the message is sent, the plugin stores the value in the project's secret file, replaces it in your message with `{{secret:NAME}}`, and tells you it was saved and the value was not sent. No commands to remember.
- **A tool reads something that contains a secret** (reading `.env`, a command printing credentials, a database query returning a password). Before the result goes to the model, secrets are masked as `[密钥: <type>, <fingerprint>]` and card numbers as `[卡号: 尾号 1234]` (last four digits only).
- **Claude runs `git commit` or `git push` for you.** The plugin scans first: staged changes for a commit, every commit the remote doesn't have yet for a push. A finding blocks the command and is reported as `file:line:type`. Commits and pushes with `--no-verify` are refused.
- **You run `git commit` or `git push` yourself in a terminal.** These are scanned too. The first time you open a project after installing, the plugin sets up [gitleaks](https://github.com/gitleaks/gitleaks) and hooks it into the project's pre-commit and pre-push checks. You type nothing, and the project's existing hooks keep running. See [Taking over the project's git checks](#taking-over-the-projects-git-checks).
- **The model needs to use a secret.** It writes `{{secret:NAME}}` as-is in a Bash command or an MCP tool argument. The plugin runs the call with the real value and hands back a masked result. The real value reaches only that one child process (for Bash it is passed through an environment variable, never spliced into the command text or shown on the process command line) and never enters the transcript.
- **No output carries a secret value**: not messages, errors, logs or the self-check report. Every interception fails closed: if it errors, the call is refused.

It runs inside the Claude Code process. It starts no extra process, needs no Node or other runtime, and makes no network requests (the gitleaks packages ship inside the plugin). Tested on Windows. The code is written to be cross-platform, but macOS and Linux are untested.

The messages and mask labels the plugin shows are in Chinese.

## Install

At the Claude Code prompt (Claude Code 2.1.275 or later):

```
/plugin install secretguard --marketplace graybox-works/secretguard
```

It asks whether to add the marketplace (answer `y`), then which scope to install in. Nothing to configure after that: the next time you open Claude Code in a git project, gitleaks and the project's pre-commit and pre-push checks are set up for you.

To try it for one session without installing, clone the repository and run `claude --plugin-dir /path/to/secretguard`.

## Usage

```bash
/secretguard doctor     # self-check: can the scanner run, which secret files are registered, are the git checks hooked up (re-hooks anything that isn't)
```

- **Paste a secret**: just say "the database password is xxx" or "use this token: xxx", or paste a whole block of configuration.
- **Leave one message alone** (say you're pasting an example from documentation): start it with `secret-ok:`.
- **Something looks random but matches no known secret type**: you get a one-line notice and nothing is masked. Send it again as "password is xxx" or "token: xxx" and it will be stored.

## How secrets are recognized

1. **Exact match against registered values** (the most accurate). Registered by default: `~/.aws/credentials`, private keys under `~/.ssh`, `~/.netrc`, `~/.git-credentials`, `.env*` in the project root (except `.example`, `.sample` and `.template`), and the plugin's own secret file. Tokens that the rules recognize in `~/.npmrc`, `~/.pypirc`, `~/.docker/config.json` and `~/.config/gh/hosts.yml` are registered as well, and so are environment variables whose names look like secrets. Values are cached by file modification time and held only in memory. Each value is also registered in its JSON-escaped, URL-encoded, form-encoded, Base64 (encoded alone, or together with other content such as `user:password` in a Basic auth header), hex and reversed forms. Values shorter than 6 characters are not registered, because masking them everywhere would hit too much ordinary text.
2. **Rules.** `rules/gitleaks.toml` is the gitleaks default rule set, unmodified (MIT, licence in `rules/gitleaks.LICENSE`). `rules/secretguard.toml` adds rules for passwords in connection strings, tokens in request headers, environment-variable assignments, and passwords written in Chinese. `rules/prompt.toml` applies only to what you type (short passwords in conversational phrasing). All three use the gitleaks TOML format, and you can add your own.
3. **Card numbers.** 14 to 19 digits that pass the Luhn check, whose prefix and length match a card network that still issues such cards (12 and 13 digits never count, 14 is Diners only, 15 is Amex only), and that are grouped the way a card is printed when separators are present. Public test card numbers are let through. Timestamps that start with a date and time, decimals, phone numbers with a country code, and IDs glued to other letters or digits with a hyphen or underscore (`job-…`, `…-code`, `task_…`) are not card numbers. Card numbers are masked, never stored.

When a `name: value` rule captures a value that is really an identifier made of words (for example `auth:` followed by something like `allowWithLimit2` or `user_authorization_2fa`), it is not treated as a secret. A value after `password` still is.

The registered files themselves can't be read or printed with `cat`. Using one without printing it, such as `source .env`, is allowed.

## Taking over the project's git checks

Install the plugin and open Claude Code in a git project. It does the two things below on its own and says so once in the session. When everything is already in place it changes nothing and says nothing.

1. **Sets up gitleaks**, pinned to 8.30.1. The release packages for each platform ship in the plugin's `vendor/gitleaks/`. After a SHA-256 check, the binary is extracted to one shared location, `~/.secretguard/bin/`, used by every project. No installer is left behind and nothing is downloaded. Seven packages are included: Windows (x64, arm64, 32-bit), macOS (arm64, x64) and Linux (x64, arm64).
2. **Hooks into the project's pre-commit and pre-push checks.** A commit scans the staged changes, and a push scans the commits the remote doesn't have. A finding blocks the operation and is reported as `file:line:type` with no value shown. With no findings, the project's original hooks run next. The rules are the same set the plugin uses (gitleaks defaults, `rules/secretguard.toml`, and the project's own `rules`), with the same allowed paths.

Where the hook goes depends on who owns the project's hooks directory:

| The project | What the plugin does |
| --- | --- |
| Uses the default `.git/hooks` | Puts `pre-commit` and `pre-push` in `.git/hooks`. An existing hook is renamed to `<name>.pre-secretguard` and runs after the scan |
| Has its hooks directory moved elsewhere by global config, and the scripts there go on to run the same-named script in `.git/hooks` | Same as above: puts them in `.git/hooks` and changes no git setting |
| Has its hooks directory moved elsewhere with no chaining back (husky and similar) | Adds a layer in `.git/secretguard/hooks` and points **this repository's** `core.hooksPath` at it. Every script in the layer forwards to the original directory unchanged, and only `pre-commit` and `pre-push` scan first. The original setting is recorded in `.git/secretguard/` |

- It touches only this project's `.git` directory. It changes no global git setting and puts no file in the working tree.
- **To opt out**, set `"gitHooks": false` in `.secretguard.json` at the project root and open Claude Code once more. Everything is put back: renamed hooks get their names back and a changed hooks-directory setting is restored.
- If another tool resets the hooks directory (husky does this on `npm install`), the plugin hooks in again the next time you open Claude Code.
- If the gitleaks binary is missing or won't run, commits and pushes are blocked with an explanation. Opening Claude Code once reinstalls it.
- A person who insists on skipping (`git commit --no-verify`) can't be stopped; git leaves that door open for humans. When Claude runs a commit or push with `--no-verify`, the plugin refuses it.

## Project configuration (optional)

Put a `.secretguard.json` in the project root:

```json
{
  "secretFiles": ["config/prod.env", "deploy/keys/*.pem"],
  "storeFile": ".secretguard/secrets.env",
  "allowPaths": ["fixtures/", "*.snap"],
  "rules": ["tools/my-rules.toml"],
  "gitHooks": true
}
```

| Key | Meaning | Default |
| --- | --- | --- |
| `secretFiles` | The project's own secret files: their values are registered and the files can't be read. The file-name part may use a wildcard (`deploy/keys/*.pem`); the directory part may not | none |
| `storeFile` | Where pasted secrets are stored (dotenv format; lines are only appended, existing lines are left alone) | `.secretguard/secrets.env` |
| `allowPaths` | Paths where rules and card numbers are not applied (registered values still are). Test-data directories and `.example` files are allowed by default | none |
| `rules` | The project's own rule files | none |
| `gitHooks` | Whether to take over this project's pre-commit and pre-push checks, so git commands you type yourself are scanned too. Set `false` to leave them alone and undo an earlier takeover | `true` |

If this file is broken (not valid JSON), chat messages and tool calls are blocked with an explanation until you fix it. Without the configuration the plugin can't know which secret files the project registered, so it does not carry on regardless.

The `.secretguard/` directory comes with its own `.gitignore` containing `*`, so the stored secrets and the fingerprint salt can't get into git.

## Where it intercepts

| Event | What it does |
| --- | --- |
| `prompt.submit` | What you type: stores secrets and substitutes placeholders. Messages arriving from other sessions are masked but not stored |
| `command.run` | Slash-command arguments: the same (a slash command's text can't be rewritten at `prompt.submit`) |
| `tool.run` (Bash, PowerShell, Read, Grep, Glob, and MCP tools whose names look like a browser or a database) | Before running: refuses reading secret files, refuses commits and pushes that carry secrets or skip checks, and runs calls that contain placeholders on the model's behalf. After running: masks the result |
| `session.append` | Safety net: every line about to enter the transcript and go to the model is masked once more (`@file` attachments, output of `!` commands, results of tools not covered by `tool.run`, content injected by other hooks) |
| `session.start` | Sets up gitleaks and hooks into the project's pre-commit and pre-push checks (see above); runs the self-check and reports problems once |

Which MCP tools are watched can be changed in the plugin setting `mcpTools` (words separated by `|`). For an MCP tool that isn't watched, a call with a placeholder in its arguments is blocked with an explanation rather than sent with the placeholder as literal text. Results of those tools are still masked by `session.append`.

If you have other settings or plugins with a pre-tool-call hook: hooks from settings (`PreToolUse`) run before this plugin, and a call one of them refuses never reaches it. That doesn't weaken anything, because the call didn't run.

## Known limits

- **With Bash covered, the progress display while a command runs is gone** (the "elapsed · lines" counter and the "ctrl+b to run in background" hint). The result shows as usual when the command ends. This is the cost of the `tool.run` event itself, as measured. WebFetch and WebSearch are left uncovered for this reason, and their results are masked by `session.append`.
- **A placeholder inside a command within a command**, such as `bash -c '…'` or `ssh host '…'`, has its real value interpreted again by the inner shell. A value containing `$`, quotes or spaces may come out changed. Put the value in an environment variable and reference that instead: `X={{secret:NAME}} bash -c 'echo "$X"'`.
- **Commands with placeholders are run by the plugin**: there is no output while they run, they can't be sent to the background, and the timeout is at most 10 minutes. They don't go through the Bash tool's own sandbox. Permission checks apply as usual, to the command as written with the placeholder.
- **Masked content breaks exact-text edits.** For a line with a secret in it, the model sees the masked form, so using that as `old_string` can't change the line. Edit around the line, or move the value into the secret file.
- **Short all-letter passwords are not recognized** (`password: iloveyou`) unless already registered. Neither are word-plus-digit passwords in command output or file content (`password: MyDogSparky7`), because the gitleaks generic rule treats values containing common English words as non-secrets. The same thing typed by you in the chat is recognized. To cover such passwords, register the file they live in under `secretFiles`.
- **An ID of 16 to 19 digits that matches a card network's prefix and happens to pass the check digit is masked as a card number** (roughly one in ten such IDs). This is deliberate: the shape can't be told apart from a real card number, so the plugin errs toward masking.
- **A project never opened in Claude Code is not hooked up yet.** Git commands you type yourself are scanned only after the project has been opened in Claude Code once.
- **Deeply hidden workarounds get through**: a command downloaded at run time, or decoded from Base64 and piped to a shell, doesn't look like a commit or a push.
- On machines managed by an organization, a personally installed plugin doesn't receive `@file` attachment lines or content injected by settings hooks, so the safety net can't cover them. Covering everything requires an administrator to install it as an organization plugin.

## Development

```bash
bash scripts/test.sh                 # generate test rules, validate the plugin, run the plugin tests (missed and wrongly-blocked sample counts are printed here), then the real git, real bash and takeover checks (these need node)
TSC=/path/to/typescript/bin/tsc bash scripts/test.sh    # with a type check as well
node --import ./scripts/ts-resolve.mjs tests-node/git-real.mjs        # the pre-commit and pre-push scans against real git
node --import ./scripts/ts-resolve.mjs tests-node/fill-real.mjs       # placeholder substitution in every quoting position, against real bash
node --import ./scripts/ts-resolve.mjs tests-node/takeover-real.mjs   # the takeover against real git and real gitleaks: is a hand-typed commit blocked, do the original hooks still run, is the opt-out clean (no push, no network)
node --import ./scripts/ts-resolve.mjs scripts/bench.mjs              # time to scan 100 KB of text
node --import ./scripts/ts-resolve.mjs scripts/scan-transcripts.mjs <transcript dir> <details.jsonl>   # count what would be masked in existing transcripts (counts, types and locations only)
```

- `src/` is pure logic (rule parsing, matching, masking, shell command analysis, patch scanning). `hooks/register.ts` only wires up events.
- Fake secrets in the tests are all assembled at run time. The repository holds no complete value.
- Setting the environment variable `SECRETGUARD_TRACE=<file>` records the milliseconds each interception took (event name, milliseconds, hit count and types only).
- `tests/rules.generated.ts` is generated from `rules/*.toml` by `scripts/gen-fixtures.mjs` and is not committed.

## Third-party

- `rules/gitleaks.toml` comes from [gitleaks](https://github.com/gitleaks/gitleaks) (MIT), unmodified. Its licence is in `rules/gitleaks.LICENSE`. When loaded, the trailing delimiter of each secret pattern is widened (`widenTail` in `src/rules.ts`); the file itself is untouched.
- `vendor/gitleaks/` holds the official gitleaks 8.30.1 release packages (MIT), unmodified. Each package's SHA-256 is listed in `PACKS` in `src/takeover.ts` and checked before installing. The licence is in `vendor/gitleaks/LICENSE`. To upgrade: replace the packages, update `GITLEAKS_VERSION` and `PACKS`, and replace `rules/gitleaks.toml` with the one from the new version.
- The approach draws on fajarhide/no-leaky (intercepting in three places, matching registered values, the `secret-ok:` escape, masking as type plus fingerprint) and JeongJaeSoon/agent-guard (no result when the scan errors). No code was copied from either.

## License

MIT. See [LICENSE](LICENSE). Bundled third-party files keep their own licences, listed above.
