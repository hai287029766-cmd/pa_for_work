# dudu-core 示例配置（主配置、技能、工具、价目、M4b / M5a 插件）

本目录只作示例参考，**不会**自动安装到用户配置目录。需要启用时，按需复制到配置/状态目录（默认 `~/.config/dudu-core/config.json` 与 `~/.local/state/dudu-core/`）。

- `config.example.json` → 主配置示例模板。推荐先运行 `python3 tools/install.py --init --profile <lark-profile>` 自动探测本机底座并生成 `~/.config/dudu-core/config.json`，再按需对照本模板补充 `team_chat_id`、`pricing`、`_optional_social_groups`、`_optional_dm_escrow` 或其他可选插件配置。
- `role_templates/` → 经实践打磨的角色设定与群聊人设模板库（`主理.ROLE.md`、`研发部.ROLE.md`、`内容调研.ROLE.md`、`设计部.ROLE.md`、`交际花.ROLE.md`、`交际花-人设指引.md`、`私聊托管.ROLE.md`）；运行 `python3 tools/install.py --seed-roles` 可一键生成推荐部门并自动套用对应模板，其余角色可按需手动复制。
- `skills.example.json` → 复制为 `~/.local/state/dudu-core/skills.json`，再用 `dudu roles set <角色名> skills+=doc-review` 挂给对应部门（内核会自动将 `~` 展开为绝对路径）。
- `tools.example.json` → 复制为 `~/.local/state/dudu-core/tools.json`（含常用与示例插件登记；`code-review-check` 与 `release-check` 仅作自定义工具登记格式参考，按自身环境修改或删除）：
  - `dm-escrow-submit` 与 `lark-auth` 均设为 `sandbox_ok: false`、`needs_credentials: true`、`outward: false`，由内核在沙箱外受控代理执行（普通群 `is_social` 与只读部门禁止调用 `lark-auth`）；
  - `code-review-check` 设为 `sandbox_ok: true`，可运行在沙箱内；
  - `release-check` 设为 `needs_credentials: true`，由内核在沙箱外代跑。
- `pricing.example.json` → 将 `pricing` 节点合并到 `~/.config/dudu-core/config.json`（单价单位为每百万 token；未配价目的模型只显示 token 数，订阅制底座显示「订阅内」）。
- `m4b_tools.json` → 按需将条目并入 `~/.local/state/dudu-core/tools.json`：
  - `triage-gitlab`、`triage-meego`、`mr-dashboard`、`meego-dashboard` 设为 `needs_credentials: true`，由内核在沙箱外代跑；登记 `mr-dashboard` / `meego-dashboard` 后，私聊 `/mr [天数]` 与 `/meego` 自动出纯展示卡片（加 `--text` 出纯文字）；
  - `gitlab-reply`（`outward: true`，`path_params: ["repo"]`，`free_params: ["iid", "body"]`）与 `meego-reply`（`outward: true`，`params: ["space"]`，`free_params: ["work-item-id", "body"]`）统一走内核 R9 按仓库/按空间长期授权与 G2 参数白名单防绕过校验（`free_params` 允许变动正文与条目编号通过 G2 白名单但不锁定进长期规则，仍拒绝一切未声明参数、短参数别名与 `..` 路径穿越）。
- `m4b_routines.json` → 示例每 10 分钟定时跑 `triage-gitlab` 与 `triage-meego` 的 `command` 例行配置（默认 `enabled: false`、`wake: "never"`）；如需启用，核对 `cwd` 路径后执行 `dudu routines install <路径>` 并按需 `dudu routines enable <id>`。
- `m5a_tools.json` → 按需将条目并入 `~/.local/state/dudu-core/tools.json`：
  - `send-as-user`（`needs_credentials: true`，`outward: true`，`params: ["to", "chat-id", "category"]`，`free_params: ["text", "idempotency-key"]`）：以本人身份发飞书消息，统一纳入内核 R9 按收件人或类别长期授权与 G2 参数白名单防绕过校验；默认走 `lark-cli` 默认本人登录档（或 `DUDU_USER_PROFILE` / `feishu.user_profile`），绝不误用 bot 档；
  - `web-read`（`needs_credentials: true`，`outward: false`）：需登录网页读取插件，使用 `<state_dir>/plugins/web-profile/<site_slug>` 独立隔离目录（严禁触碰用户默认浏览器目录），遇扫码登录页时自动私聊推送提醒并在进程内等待登录后自动续读，正文快照落盘于 `<state_dir>/plugins/web-snapshots/` 并按 30 天自动清理。若在外部普通群启用 `web-read` 读取需飞书 SSO 登录的页面，须将登录域（如 `accounts.feishu.cn`）一并列入该群 `web_read_domains`；默认拦截 RFC1918/ULA/CGNAT 等私网地址，内网站点可由本人在配置中设 `web_read.allow_private_network: true`。
- `bot_attachment_tools.json` → `send-bot-attachment`（`needs_credentials: true`，`outward: true`，`params: ["reply-to", "chat-id", "kind", "file"]`，`path_params: ["file"]`，`free_params: ["idempotency-key", "thread-id"]`）：以当前机器人身份向指定原话题受控发送本地 `.txt` 文件与 `.png` 原图；受 `config.json` 中受保护的 `bot_attachment` 白名单约束（目录白名单、真实路径防软链逃逸、会话/话题限制、30 天文件锁防重复、发送后读回 `file_key` / `image_key` 与话题锚点核验）。
