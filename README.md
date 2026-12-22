# pa_for_work（内核：`dudu-core`）

基于飞书会话的个人多智能体工作 PA（Personal Assistant）。核心设计原则：**单进程、单飞书长连接、文件即上下文、轻重会话分离、安全保底线**。支持通过 `--name` 或私聊 `/助手名` 完全自定义你的助手名称（并提供 `pa` 与 `dudu` 两个等价 CLI 命令）。

## 产品亮点

1. **一个会话管理所有项目**：支持项目与子项拆解，依托飞书话题持续跟踪推进，告别多工具多窗口来回切换。
2. **秘书统筹 + 多项目角色子 Agent**：一个主理秘书统一接单，按职责将工作分发给各项目角色子 Agent（如研发部、内容运营、策略产品等），完成后汇总回原会话或原话题。
3. **多底座随时切换与故障自动兜底**：支持飞书指令随时切换底座，默认底座额度不足或不可用时自动按备用链无感切换（支持 Codex、Claude、Gemini、DeepSeek，并可经兼容中转接入 Kimi、GLM 等模型）。
4. **私聊托管与群聊双栖互动**：支持飞书私聊分级托管与普通群互动回复、支持发送表情包；可自定义人设风格并灵活划定回复范围（既能闲聊接梗，也能只读查证业务知识库/MR/工单），察言观色知分寸，遇到老板或需本人拍板事项绝不越权瞎说。
5. **上下文自动治理与轻重分离**：文件化自动管理角色记忆与交接上下文，保证项目专注度与产出质量；角色子 Agent 长期跟项目走、专注统筹与轻活，重活自动拉起独立执行会话，干完即收不污染主上下文。

## 架构与安全底座

- **文件即上下文**：每个角色的 `ROLE.md`、`MEMORY.md`、`HANDOFF.md` 与项目卡 `PROJECT.md` 均保存在你的知识库目录（默认 `~/dudu-workspace`），会话轮转或崩溃恢复后可直接接续。
- **分级安全与长期授权**：主理与部门均注入 `permissions.deny` 禁读凭据与内核目录；`codex` 任务会话启用 Codex `default_permissions="dudu"` 文件与命令限制，外部普通群 `dsh` 会话启用 macOS `sandbox-exec` OS 级只读沙箱（`agy` 主理与部门默认仅注入 `permissions.deny`，设 `agy.sandbox_departments: true` 可开启 `agy --sandbox`；`dsh` 需联网访问模型 API 且进程环境持 API Key，建议为外部群配置独立限额 Key）；对外写操作必须经本人私聊 `/同意` 或 `/同意并以后不再问` 放行。
- **本地只读看板与可插拔扩展**：内置本机只读 Web 看板（默认 `http://127.0.0.1:61980`），并开箱自带 GitLab/Meego 分诊与总览卡片、L3 私聊托管、普通群生活服务与只读查询、需登录网页读取等独立插件。

## 文档导航

- [最佳实践与偏好配置](docs/最佳实践与偏好配置.md)：**必读推荐**——多底座分工（主理优先 `claude` 降级 `gemini -> codex`、内容调研用 `gemini`、研发用 `codex`）、起手子代理设置、三层会话执行纪律与高信噪比输出风格
- [用户手册](docs/用户手册.md)：日常私聊/团队群用法、全部飞书快捷指令、审批授权流程与本机常用命令
- [功能说明](docs/功能说明.md)：系统架构、三层调度模型、防重放与崩溃接管、分级安全护栏与插件总览
- [设计方案](docs/设计方案.md)：精简内核设计规格与约束说明
- [示例与插件配置](docs/examples/README.md)：主配置模板、角色设定模板库、技能、工具插件、价目与例行任务配置指南

## 运行环境要求

- **操作系统**：macOS（服务托管依赖 `launchd`，本地 IPC 鉴权依赖 macOS `LOCAL_PEERPID`）。
- **基础依赖**：
  - `python3`（3.9+，兼容 macOS 自带 Python 3.9）及 `PyYAML>=6.0`（见 `requirements.txt`）
  - `node`（用于 `tools/launcher.mjs` 启动守护与 `web-read` 插件）
  - `lark-cli`（已安装并完成飞书机器人应用配置）
  - **至少一个执行底座 CLI**：`agy`（支持 `claude` / `gemini`）或 `codex`（可只装其一，也可同时安装互为备用）

## 快速上手（5 步跑通）

### 1. 克隆仓库并配置命令路径

```bash
mkdir -p ~/Projects
git clone https://github.com/hai287029766-cmd/pa_for_work.git ~/Projects/pa_for_work
cd ~/Projects/pa_for_work
python3 -m pip install -r requirements.txt
```

将仓库 `bin/` 加入 PATH（写入 `~/.zshrc` 并 `source ~/.zshrc`，同时提供 `pa` 与 `dudu` 命令）：

```bash
export PATH="$HOME/Projects/pa_for_work/bin:$PATH"
```

### 2. 配置飞书机器人与 `lark-cli`

在飞书开放平台创建一个自建机器人应用，并在本机通过 `lark-cli` 登录并命名一个配置档（例如 `dudu`）：

- **必须开启长连接事件订阅**：订阅 `im.message.receive_v1`（接收消息），且同一 `app_id` 不要同时在其他进程/旧服务里重复开启长连接消费者。
- **建议开通的机器人权限**：接收/发送单聊与群聊消息、回复表情、消息置顶（若启用团队群自动置顶名册）。
- 若需使用 `send-as-user`（以本人身份发消息）或通讯录解析插件，还需在 `lark-cli` 完成用户身份授权。

### 3. 一键生成初始配置

执行初始化命令（会自动探测本机已安装的 `agy` / `codex`，生成 `~/.config/dudu-core/config.json` 并创建工作目录）：

```bash
python3 tools/install.py --init --profile my-pa --name 阿福
```

常用可选参数与推荐分工：

- `--name <助手名称>`：自定义你的助手显示名（如「阿福」「小秘」「Jarvis」），会自动同步到团队名册、管理看板标题和默认私聊代发署名；后续也可随时在飞书私聊发送 `/助手名 <新名称>` 热更新
- `--knowledge <路径>`：指定知识库目录（默认 `~/dudu-workspace`）
- `--projects <路径>`：指定项目目录（默认 `~/Projects`）
- `--lead-backend <claude|gemini|codex>`：显式指定主理默认底座；推荐装好 `agy` + `codex` 双底座，**主理默认优先用 `claude`（降级顺序 `gemini -> codex`，也可随时 `/切换 gemini`），把 `codex` 专用于「研发部」与写代码任务会话**（若初始化时仅检测到 `codex`，主理会暂落 `codex`，装完 `agy` 后在私聊发送 `/切换 claude` 或 `/切换 gemini` 即可切换）
- `--force`：覆盖已有配置文件（慎用，已有配置建议保留或备份）

初始化完成后，可按需一键预置推荐部门及完整角色模板（不会覆盖已有角色与自定义文件）：

```bash
python3 tools/install.py --seed-roles
```

若需完整字段说明或自定义团队群、模型价目与分工细节，可参考 [config.example.json](docs/examples/config.example.json) 与 [最佳实践与偏好配置](docs/最佳实践与偏好配置.md)。

### 4. 安装前预检与启动 `launchd` 服务

先运行预检（会核查配置、`node`、`lark-cli`、主理所需底座、事件消费冲突及 macOS 后台读目录权限）：

```bash
python3 tools/install.py --check
```

全部为 `[PASS]`（单底座环境下未安装的可选备用底座显示 `[WARN]` 且总结果为可通过）后，安装并启动后台服务：

```bash
python3 tools/install.py --install
```

服务由 `~/Library/LaunchAgents/com.dudu.core.plist` 托管，开机自启、异常自动拉起。

### 5. 配对绑定（关键）

在终端生成一次性 6 位配对码：

```bash
dudu pair
```

随后在飞书打开你的机器人（如 `阿福` / `Dudu`）**私聊**，发送：

```text
/绑定 <6位配对码>
```

收到「配对成功」回复即绑定完成，之后机器人仅响应你本人的私聊（以及你配置过的团队群内本人指令）。

## 飞书常用指令

### 私聊与团队群通用

- `/状态`：查看主理与各部门当前状态、底座与排队数
- `/看板` 或 `/看板 <项目|角色名>`：查看全局进度卡或指定项目/部门详情
- `/名册`：查看团队角色、负责项目与群用法说明（配置了 `feishu.team_chat_id` 时同步更新并置顶）
- `/派 <角色名> <任务>`：跳过主理直接把任务投递到指定部门信箱
- **直接点名部门**（私聊与团队群通用）：如 `研发部 你在干嘛`、`研发部，修一下这个问题`、`@研发部 请查一下` 直接直达对应部门并由其回复；角色名后无空格或标点的普通问句（如 `研发部怎么样了`）仍走主理
- `/mr [天数] [--text]`、`/meego [--text]`：输出 GitLab MR / Meego 事项总览卡（需先按示例启用对应插件）

### 团队群话题用法

配置 `feishu.team_chat_id` 后（需手工编辑 `~/.config/dudu-core/config.json`，`team_chat_id` 受安全策略保护不可通过对话修改）：

- 在团队群直接发需求或点名（如 `研发部，修一下这个问题`）：由对应部门或主理执行，结果自动**原话题回复**。
- 角色新增、修改、删除或挂靠项目变化时，后台自动更新并置顶团队群名册。

### 仅限私聊的敏感指令

团队群内发送以下指令会被内核直接拦截：

- `/绑定 <配对码>`：首次配对或重新绑定（换绑前需在终端运行 `dudu pair --force`）
- `/切换 <claude|gemini|codex>`：手动切换主理底座（下一轮生效）
- `/助手名 <新名称>`（或 `/改名 <新名称>`）：随时自定义助手名称，同步更新名册、看板与默认代发署名
- `/授权 [全部]`、`撤销第 <N> 条`：查看或撤销对外工具的长期授权规则
- `/同意 [<编号>]`、`/拒绝 [<编号>]`、`/同意并以后不再问 [<编号>]`：审批对外写操作申请

## 常用本机 CLI 命令

```bash
dudu status                                  # 查看各角色状态与排队数
dudu board --url                             # 查看本机只读看板地址（需配合状态目录内的 board_token）
dudu roles list                              # 列出所有角色与备用底座
dudu roles add 研发部 --backend codex --duty "负责代码实现与评审"
dudu roles add 私聊托管 --backend deepseek --read-only --duty "L3 私聊托管只读查证"
dudu project list                            # 列出已登记项目
dudu project add my-app --name "我的项目" --paths ~/Projects/my-app --department 研发部
dudu tools list                              # 查看已登记工具插件
dudu routines list                           # 查看定时例行任务
dudu routines upsert ./dm-escrow-watch.json --enable  # 增量新增/更新单条例行
dudu routines remove dm-escrow-watch                  # 仅移除单条例行
dudu approvals list                          # 查看生效中的对外长期授权
dudu config get                              # 查看生效配置
```

主理在私聊中收到指令后，也可以自己通过 `dudu roles add` / `dudu project add` 等命令帮你创建部门和项目。

## 可选插件与示例配置

`dudu-core` 内核与插件完全解耦，仓库 `plugins/` 目录开箱自带以下独立插件（默认不启用）：

- **GitLab / Meego 分诊与总览**（`triage-gitlab`、`triage-meego`、`mr-dashboard`、`meego-dashboard`、`gitlab-reply`、`meego-reply`）
- **以本人身份发飞书消息**（`send-as-user`）
- **飞书 CLI 增量权限扫码直推**（`lark-auth`，自动预检应用后台权限、向本人私聊直推授权链接与二维码，扫码后当轮自动续跑）
- **需登录网页读取**（`web-read`，独立浏览器配置目录隔离，遇登录页自动私聊通知扫码后继续读取）
- **L3 私聊托管**（`plugins/dm_escrow.py` 与 `dm-escrow-submit`：按联系人分级托管飞书私聊，VIP 与外部联系人硬隔离，内部同事支持轻量快回与只读部门深查后经四道硬护栏代发，通过单条例行 `upsert/remove` 启停，到期自动收口并汇总）
- **外部普通群只读响应与生活服务**（`web-search`、`gitlab-read`、`meego-query` 实时缺陷/需求只读、`feishu-doc-read` 飞书文档只读、`life-lbs` 脱敏定位与高德周边/天气/路线/节假日/短剧推荐、`mcp-bridge` 只读桥接如 `12306-mcp`、`meme-search`，支持引用消息原文回查与可选 `watch_owner_mentions` 旁听 `@本人`）

启用方法、配置字段与例行定时配置见 [docs/examples/README.md](docs/examples/README.md)。

## 目录结构

| 路径 | 用途 |
|---|---|
| `dudu_core/` | 核心调度内核（飞书收发、信箱、运行器、权限护栏、审批、看板、CLI） |
| `plugins/` | 可选独立插件（GitLab / Meego、本人发消息、需登录网页读取） |
| `tools/` | 安装预检脚本 `install.py`、守护启动器 `launcher.mjs`、冒烟测试 `smoke_restart.sh` |
| `docs/examples/` | 配置、工具、技能、价目与例行示例模板 |
| `~/.config/dudu-core/` | 运行配置 `config.json`、配置备份与本机鉴权密钥 `owner.key` |
| `~/.local/state/dudu-core/` | 运行态数据（信箱、会话日志、工具与例行登记、飞书游标与投递记录） |

## 安全机制说明

- **本机 IPC 鉴权**：`dudu` CLI 写操作通过 macOS `LOCAL_PEERPID` 校验进程归属，并要求携带 `0600` 权限的 `owner.key`；子代理运行期间仅持有绑定进程组（`pgid`）的临时会话令牌，未授权进程只能只读查询。
- **凭据隔离**：`agy` 与 `codex` 运行时均注入受保护路径黑名单（禁读 `.ssh`、`.lark-cli`、`.config/dudu-core`、`owner.key` 等）；需要访问外部凭据的工具标记 `needs_credentials: true`，由内核在沙箱外代跑。
- **受保护配置项**：`owner.*`、`feishu.dm_chat_id`、`feishu.team_chat_id`、`paths.*`、`agy.sandbox*` 与凭据路径禁止通过 `dudu config set` 修改，只能本人手工编辑配置文件。

## 常见问题

- **`--check` 报 `documents_probe` 失败（Operation not permitted）**：macOS TCC 限制了 `launchd` 后台进程访问「文稿 / 桌面 / 下载」目录。把 `paths.knowledge` 放到 `~/dudu-workspace`（用户主目录下非受保护目录），或在「系统设置 → 隐私与安全性」中放行后重跑 `--check`。
- **`--check` 报事件消费冲突**：同一个飞书 `app_id` 同时只能有一个长连接消费者。停掉旧机器人进程或换一个独立的飞书机器人 profile 后重试。
- **查看运行日志**：检查 `~/.local/state/dudu-core/logs/dudu-core.error.log`、`~/.local/state/dudu-core/logs/dudu-core.log` 与 `~/.local/state/dudu-core/runs/<run_id>/`。
- **卸载后台服务**：
  ```bash
  python3 tools/install.py --uninstall
  ```

## 自检测试

```bash
python3 -m unittest discover -s tests
bash tools/smoke_restart.sh
```

## 开源协议

本项目采用 [MIT License](LICENSE) 开源。欢迎 Fork 与提交 Pull Request。
