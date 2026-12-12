# secretguard

[English](README.md) | 中文

Claude Code 插件：让密钥的值到不了模型那边。

- 你把密钥、密码直接贴进对话 → 插件在发出去之前把值存进项目的密钥文件，这句话里的值换成 `{{secret:名字}}` 再发，并提示「已存成 X，值没发出去」。不用记任何命令。
- 工具读出来的内容（读 `.env`、命令打出了凭证、数据库查出了密码）→ 交给模型之前，里面的密钥遮成 `[密钥: 类型, 指纹]`，卡号遮成 `[卡号: 尾号 1234]`。
- Claude 替你 `git commit` / `git push` 之前先扫：提交扫暂存区，推送扫远端还没有的所有提交；扫到就拒，报 `文件:行号:类型`。带 `--no-verify` 的提交、推送直接拒。
- 你自己在终端敲的 `git commit` / `git push` 也扫：装上以后第一次打开项目，插件自己把 [gitleaks](https://github.com/gitleaks/gitleaks) 备好、把这个项目的提交前和推送前检查接上，不用敲任何命令，项目原来的检查照旧跑。见下面「接管项目的 git 检查」。
- 模型要用密钥时，在 Bash 命令或 MCP 工具的参数里原样写 `{{secret:名字}}`，插件拿真值代为执行，结果遮好再交回去。真值只进那一个子进程（Bash 是经环境变量给的，不拼进命令文本，也不出现在进程的命令行上），不进会话记录。
- 任何输出（提示、报错、日志、自检报告）都不带密钥的值。每一处拦截出错就拒，不放行。

在 Claude Code 进程里跑，不另起进程，不需要 Node 或别的运行环境，不联网（gitleaks 的程序包带在插件里）。Windows 上实测过；代码照跨平台写，macOS / Linux 没实测。

## 安装

在 Claude Code 的输入框里敲这一行（要 Claude Code 2.1.275 或更新）：

```
/plugin install secretguard --marketplace graybox-works/secretguard
```

它会先问要不要加这个市场（答 `y`），再问装在哪个范围。装好以后什么都不用配：下次在 git 项目里打开 Claude Code，gitleaks 和项目的提交前、推送前检查会自己备好。

只想试一次、不安装：把仓库拉下来，`claude --plugin-dir /路径/secretguard`。

## 用法

```bash
/secretguard doctor                          # 自检：扫描能不能跑、登记了哪些密钥文件、git 的检查接没接上（没接好的顺带再接一遍）
```

- 贴密钥：直接说「数据库密码是 xxx」「用这个 token: xxx」，或者把整段配置贴进来。
- 这一句不要管（比如贴的是文档里的示例）：以 `secret-ok:` 开头。
- 像随机串、但认不出是哪种密钥的：只提醒一句，不遮。写成「密码是 xxx」「token: xxx」再发就会存。

## 认密钥靠什么

1. **登记的原值整段比对**（最准）。默认登记：`~/.aws/credentials`、`~/.ssh` 下的私钥、`~/.netrc`、`~/.git-credentials`、项目根的 `.env*`（`.example` / `.sample` / `.template` 除外）、插件自己存密钥的文件，另外 `~/.npmrc`、`~/.pypirc`、`~/.docker/config.json`、`~/.config/gh/hosts.yml` 里规则认得出的令牌和名字像密钥的环境变量也登记。按文件修改时间缓存，值只在内存里。连带登记每个值的 JSON 转义、URL 编码、表单编码、Base64（单独编的和嵌在别的内容里一起编的，比如 Basic 认证头里的「用户:口令」）、十六进制、倒写。不到 6 位的值不登记（到处遮会误伤）。
2. **规则**。`rules/gitleaks.toml` 是 gitleaks 的默认规则（原样，MIT，许可声明在 `rules/gitleaks.LICENSE`）；`rules/secretguard.toml` 是补充规则（连接串里的口令、请求头里的令牌、环境变量写法、中文写的密码）；`rules/prompt.toml` 只在你打的字上用（口语里的短密码）。都是 gitleaks 的 TOML 格式，可以自己加。
3. **卡号**：14–19 位、过 Luhn 校验、开头和位数对得上一家卡组织现在还在发的卡（12、13 位的一律不算，14 位只有大莱，15 位只有运通）、带分隔符时分得像卡面上印的；公开的测试卡号放行。年月日时分秒打头的时间戳、小数、带国家码的电话、用横线或下划线粘在别的字母数字上的编号（`job-…`、`…-code`、`task_…`）不算卡号。卡号只遮不存。

「名字: 值」这类规则抓到的值如果是个带词的标识符（比如 `auth:` 后面跟的是 `allowWithLimit2`、`user_authorization_2fa` 这种几个词拼起来的名字），不当密钥；前面写的是 password 的照认。

登记的这些文件本身不许读、不许 `cat`（`source .env` 这种只用不打印的放行）。

## 接管项目的 git 检查

装上插件、在一个 git 项目里打开 Claude Code，它自己做完下面两件事，做完在会话里说一句；已经好了的什么都不动、也不再说：

1. **备好 gitleaks**（固定 8.30.1 版）。各平台的发布包带在插件的 `vendor/gitleaks/` 里，核对 SHA-256 后解到全局一处 `~/.secretguard/bin/`，所有项目共用，不留安装包，不联网。带了 Windows（x64、arm64、32 位）、macOS（arm64、x64）、Linux（x64、arm64）七个包。
2. **接上这个项目的提交前、推送前检查**。提交扫暂存区，推送扫远端还没有的提交；扫到就拦，只报 `文件:行号:类型`，不显示值；没扫到就接着跑项目原来的检查。规则和插件里的是同一套（gitleaks 默认规则 + `rules/secretguard.toml` + 项目自己的 `rules`），放行路径也一样。

接在哪，看项目现在的检查目录是谁的：

| 项目的情况 | 怎么接 |
| --- | --- |
| 没人改过检查目录（用的是 `.git/hooks`） | 在 `.git/hooks` 放 `pre-commit`、`pre-push`；原来有的改名成 `<名>.pre-secretguard`，扫完接着跑它 |
| 检查目录被全局设置改到别处，那里的脚本会接着跑 `.git/hooks` 里的同名脚本 | 同上，放进 `.git/hooks`，不改任何 git 设置 |
| 检查目录被改到别处、不串回来（husky 这类） | 在 `.git/secretguard/hooks` 垫一层，把**本仓库**的 `core.hooksPath` 指过来；垫的每个脚本原样转给原来的目录，只有 `pre-commit`、`pre-push` 先扫一遍。原来的设置记在 `.git/secretguard/` 里 |

- 只动这个项目的 `.git` 目录，不动全局 git 设置，不往工作区里放文件。
- **不想要**：项目根 `.secretguard.json` 里写 `"gitHooks": false`，再打开一次 Claude Code 就原样退回（改过名的改回去，改过的检查目录设置改回去）。
- 别的工具把检查目录改回去了（比如 `npm install` 时 husky 重设）：下次打开 Claude Code 会再接上。
- gitleaks 程序不见了、跑不起来时，提交和推送不放行并说明原因；打开一次 Claude Code 会自动装回来。
- 人硬要跳过（`git commit --no-verify`）拦不住，这是 git 自己给人留的口子；Claude 执行的带 `--no-verify` 的提交、推送由插件直接拒。

## 项目配置（可选）

项目根放 `.secretguard.json`：

```json
{
  "secretFiles": ["config/prod.env", "deploy/keys/*.pem"],
  "storeFile": ".secretguard/secrets.env",
  "allowPaths": ["fixtures/", "*.snap"],
  "rules": ["tools/my-rules.toml"],
  "gitHooks": true
}
```

| 键 | 意思 | 默认 |
| --- | --- | --- |
| `secretFiles` | 项目自己的密钥文件：里面的值登记、文件不许读。文件名那一段可以写通配（`deploy/keys/*.pem`），目录那一段不行 | 空 |
| `storeFile` | 贴进来的密钥存到哪（dotenv 格式，只在末尾接行，别的行不动） | `.secretguard/secrets.env` |
| `allowPaths` | 这些路径里规则和卡号不认（登记的原值照认）。测试数据目录、`.example` 文件默认已放行 | 空 |
| `rules` | 项目自己加的规则文件 | 空 |
| `gitHooks` | 要不要接管这个项目的提交前、推送前检查（人自己敲的 git 也扫）。写 `false` 就不接，接过的退回原样 | `true` |

这个文件写坏了（不是合法 JSON）时，对话和工具调用都会被拦下并说明原因，修好再继续：读不出配置就不知道项目登记了哪些密钥文件，不凑合跑。

`.secretguard/` 目录自带 `.gitignore`（内容是 `*`），存的密钥和指纹用的盐进不了 git。

## 拦在哪几处

| 事件 | 做什么 |
| --- | --- |
| `prompt.submit` | 你打的字：存密钥、换占位符。别的会话发来的消息只遮不存 |
| `command.run` | 斜杠命令的参数：同上（斜杠命令的原话在 `prompt.submit` 改不了） |
| `tool.run`（Bash、PowerShell、Read、Grep、Glob、名字像浏览器或数据库的 MCP 工具） | 执行前：拒读密钥文件、拒带密钥或跳过检查的提交和推送、占位符代为执行。执行后：遮结果 |
| `session.append` | 兜底：凡是要记进会话、发给模型的行再遮一遍（`@文件` 附件、`!` 命令的输出、没挂 `tool.run` 的工具结果、别的钩子注入的内容） |
| `session.start` | 备好 gitleaks、接上项目的提交前和推送前检查（见「接管项目的 git 检查」）；自检，有问题提醒一次 |

要看住的 MCP 工具可以在插件设置 `mcpTools` 里改（用 `|` 隔开的词）。没看住的 MCP 工具，参数里写了占位符会被拦下并说明原因（不会把占位符原样发出去）；它们的结果仍由 `session.append` 兜底遮。

装了别的带「工具调用前」钩子的设置或插件时：设置里的钩子（PreToolUse）排在本插件前面，它先拒了的调用轮不到本插件，这不影响安全（调用没执行）。

## 已知的边界

- **Bash 挂上以后，命令运行中界面上的进度没了**（「已跑几秒 · 几行」和「ctrl+b 转后台」的提示），结束后照常显示结果。这是 `tool.run` 这个事件本身的代价，实测如此。WebFetch、WebSearch 因此不挂，它们的结果由 `session.append` 兜底。
- **占位符写在 `bash -c '…'`、`ssh 主机 '…'` 这种「命令里的命令」里时**，真值会被里面那层 shell 再解释一遍：值里有 `$`、引号、空格的话可能变样。这种情况把值放进环境变量再引用（`X={{secret:名字}} bash -c 'echo "$X"'`）。
- **带占位符的命令由插件代为执行**：没有运行中的输出、不能放后台、超时最长 10 分钟；它不经过 Bash 工具自己的沙箱（权限检查照常：批准的是带占位符的那条命令）。
- **读文件时遮掉的内容会让整段替换对不上**：文件里有密钥的那一行，模型看到的是遮过的样子，用它做 `old_string` 改不了那一行。改的时候绕开那一行，或把值挪进密钥文件。
- **纯字母的短密码认不出**（「password: iloveyou」），除非它已经登记过。命令输出、文件内容里「词加数字」的口令（`password: MyDogSparky7`）也认不出（gitleaks 的通用规则把带常见英文词的值当成不是密钥）；你自己在对话里这么写的会认。要管住这类口令，把它所在的文件登记进 `secretFiles`。
- **16–19 位、开头对得上卡组织、又碰巧过得了校验位的编号会被当成卡号遮掉**（十个里大约一个）。这是有意的：这个形状和真卡号分不开，宁可多遮。
- **没开过 Claude Code 的项目还没接上**：人自己敲的 `git commit` / `git push` 要等这个项目第一次在 Claude Code 里打开以后才会被扫。
- **藏得很深的绕法拦不住**：命令从网上现下、Base64 解出来再交给 shell 执行这类，字面上看不出是提交或推送。
- 组织统一管着的机器上，个人装的插件收不到「`@文件` 附件」「设置钩子注入的内容」这两类行，兜底层管不到；要全管住得由管理员装成组织的插件。

## 开发

```bash
bash scripts/test.sh                 # 生成测试用规则 → 插件校验 → 插件测试（样本的拦漏数、误拦数在这里打出来）→ 真 git、真 bash、接管三项检查（有 node 才跑）
TSC=/路径/typescript/bin/tsc bash scripts/test.sh    # 顺带类型检查
node --import ./scripts/ts-resolve.mjs tests-node/git-real.mjs                      # 拿真 git 验提交、推送前的扫描
node --import ./scripts/ts-resolve.mjs tests-node/fill-real.mjs                     # 拿真 bash 验各种引号位置下占位符换真值
node --import ./scripts/ts-resolve.mjs tests-node/takeover-real.mjs                 # 拿真 git、真 gitleaks 验接管：几种项目情况下人敲 git commit 拦不拦、原来的检查还跑不跑、撤得干不干净（不推送、不联网）
node --import ./scripts/ts-resolve.mjs scripts/bench.mjs                            # 量扫 100KB 文字的速度
node --import ./scripts/ts-resolve.mjs scripts/scan-transcripts.mjs <会话记录目录> <明细.jsonl>   # 拿现有会话记录统计会遮多少处（只出数量、类型、位置）
```

- `src/` 是纯逻辑（规则解析、比对、遮蔽、shell 命令拆解、补丁扫描），`hooks/register.ts` 只管挂事件。
- 测试里的假密钥全是运行时拼出来的，仓库里没有任何一个完整的值。
- 设环境变量 `SECRETGUARD_TRACE=<文件>` 会把每次拦截花的毫秒数记进去（只有事件名、毫秒、命中数和类型）。
- `tests/rules.generated.ts` 由 `scripts/gen-fixtures.mjs` 从 `rules/*.toml` 生成，不进 git。

## 第三方

- `rules/gitleaks.toml` 来自 [gitleaks](https://github.com/gitleaks/gitleaks)（MIT），原样未改；许可声明见 `rules/gitleaks.LICENSE`。读进来时放宽了密钥结尾的分隔符（在 `src/rules.ts` 的 `widenTail`），文件本身不动。
- `vendor/gitleaks/` 下是 gitleaks 8.30.1 的官方发布包（MIT），原样未改，各包的 SHA-256 写在 `src/takeover.ts` 的 `PACKS` 里、安装前核对；许可声明见 `vendor/gitleaks/LICENSE`。升级版本：换包、改 `GITLEAKS_VERSION` 和 `PACKS`、把 `rules/gitleaks.toml` 换成新版自带的那份。
- 做法上参考了 fajarhide/no-leaky（三处都拦、按登记的原值认、`secret-ok:` 放行、遮成类型加指纹）和 JeongJaeSoon/agent-guard（扫描出错就不给结果）；没有抄它们的代码。

## 许可证

MIT，见 [LICENSE](LICENSE)。带进来的第三方文件各自保留原许可，见上一节。
