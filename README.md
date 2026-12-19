# gemini-win-mcp — 自用本地全能力 MCP Server（Gemini 网页版）

在 Windows 11 上把「本机文件读写 + 命令执行 + 后台任务」以 MCP `2025-11-25`
（Streamable HTTP，无状态）的形式暴露给 `gemini.google.com` 的 Custom App。

- **公网入口**：抽象公网 HTTPS 反向代理层（推荐 **Cloudflare Tunnel**，备选 **Tailscale Funnel**，统一转发至 `127.0.0.1:54319`）
- **本地监听**：强制回环 `127.0.0.1:54319`（拒绝 `0.0.0.0` 等非回环地址）
- **鉴权**：fastmcp 内置 `GitHubProvider`（OAuthProxy，OAuth 2.1 + PKCE + DCR）
  - 只允许 `ALLOWED_GITHUB_LOGINS` 中的 GitHub 账号（示例 `your-github-username`，大小写不敏感）
  - 其他账号在 `/auth/callback` 阶段直接返回 **403**，不签发任何令牌
- **工具**：11 个核心原语（6 个只读 + 5 个写/执行）
- **禁止**：任何网页抓取 / 外发 HTTP 工具

---

## 1. 快速开始

### 1.1 新机一键部署（推荐：`.\scripts\bootstrap.ps1`）

在新 Windows 机器上请始终通过 `git clone` 独立部署，**切勿直接跨机拷贝 `.venv/` 或 `data/`**（虚拟环境路径与 OAuth 加密状态绑定本机）：

```powershell
git clone <your-repo-url> C:\workspace\gemini-win-mcp
cd C:\workspace\gemini-win-mcp

# 幂等一键初始化：检查依赖 -> uv sync -> 检测脏状态 -> 选择/核验公网 HTTPS 入口（Cloudflare Tunnel / Tailscale Funnel）
# -> 交互式生成 .env 与 config/policy.local.yaml -> 编译 GeminiWinMcp.exe -> 启动托盘与冒烟测试
.\scripts\bootstrap.ps1

# 也可显式指定公网入口模式（cloudflare / tailscale / manual）：
.\scripts\bootstrap.ps1 -Ingress cloudflare

# 仅初始化与编译，暂不启动托盘与冒烟测试：
.\scripts\bootstrap.ps1 -NoStart

# 重新运行向导覆写已有 .env（默认保留已有密钥）：
.\scripts\bootstrap.ps1 -Force
```

### 1.2 手动步骤（供参考或排查）

```powershell
cd C:\workspace\gemini-win-mcp

# 1) 首次：装依赖（按 uv.lock 锁定；含托盘依赖加 --extra tray，测试依赖加 --extra dev）
uv sync --extra dev --extra tray

# 2) 配置公网 HTTPS 入口（见第 2 节）与环境变量 .env（见第 3 节）
Copy-Item .env.example .env
notepad .env

# 3) 启动：直接双击根目录的 GeminiWinMcp.exe（系统托盘无黑框常驻，点击弹 WT 实时彩色日志，关窗口不断服务）
#    或通过命令行启动：
.\scripts\start_tray.ps1
# 首次安装依赖并启动托盘：
.\scripts\start_tray.ps1 -Install

# 如修改了 scripts/launcher.cs 或 assets/icon.png，重新编译 GeminiWinMcp.exe：
.\scripts\build_launcher.ps1

# 调试用前台直接运行（不设置 PYTHONPATH 也能跑）：
.\.venv\Scripts\python.exe run.py
```

启动后用另一个终端做冒烟测试：

```powershell
.\scripts\smoke_test.ps1            # 本地 + 公网 HTTPS 入口（检查 OAuth 元数据、DCR、健康检查、图标与未授权 401）
.\scripts\smoke_test.ps1 -LocalOnly # 只测本地 http://127.0.0.1:54319
```

单元测试：

```powershell
$env:MCP_EXTRA_ALLOWED_HOSTS="testserver"
.\.venv\Scripts\python.exe -m pytest -q
```

---

## 2. 公网 HTTPS 接入与网络说明

本项目服务端本身只监听本地回环 `127.0.0.1:54319`，**不耦合具体公网穿透实现**。只需通过任意公网 HTTPS 反向代理将域名流量转发至本机 `127.0.0.1:54319`（支持 SSE 流式响应与 `X-Forwarded-*` 头），并在 `.env` 中配置相同的 `MCP_BASE_URL` 即可接入 `gemini.google.com`。

### 2.1 可选公网接入方案（从零配置文档）

| 方案 | 定位 | 特点与适用场景 | 完整接入指南 |
| :--- | :--- | :--- | :--- |
| **Cloudflare Tunnel** | **主推方案** | 纯出站 TCP（`--protocol http2`）、全球 Anycast 边缘低延迟、4 条并发长连接高可用、自有域名、无虚拟网卡冲突 | [Cloudflare Tunnel 从零接入指南](docs/networking/cloudflare-tunnel.md) |
| **Tailscale Funnel** | **备用方案** | 无需自备域名、自动签发 `*.ts.net` TLS 证书、几条命令即可拉起，适合作为 Cloudflare 不可用时的快速回退 | [Tailscale Funnel 从零接入指南](docs/networking/tailscale-funnel.md) |

### 2.2 代理软件（TUN 模式）共存说明

若本机同时运行 Clash Verge Rev（TUN 模式），未做分流隔离时会导致 Cloudflare Tunnel 命中 Fake-IP（`198.18.x.x`）报 `TLS handshake with edge error: EOF` / `530`，或导致 Tailscale 出现 `DEADLINE_EXCEEDED` 与高延迟抖动。

统一的 **服务模式、TUN 路由排除、`Script.js` 全局扩展脚本与验收命令** 请参见：[Clash Verge Rev（TUN 模式）与公网隧道共存配置指南](docs/networking/clash-verge-coexistence.md)。

---

## 3. `.env` 填写清单与 GitHub OAuth App

完整模板可参考 `.env.example`（`MCP_BIND_HOST` 仅允许 `127.0.0.1`、`::1` 或 `localhost`，传入 `0.0.0.0` 等非回环地址会在启动期直接拒绝）。

| 变量 | 必填 | 默认值 / 示例 | 说明 |
| :--- | :---: | :--- | :--- |
| `MCP_BASE_URL` | ✅ | `https://<my-host>.<your-domain>` | 公网 HTTPS 根地址（末尾不要斜杠，须与公网隧道/反代域名一致） |
| `MCP_BIND_HOST` | ✅ | `127.0.0.1` | 仅允许回环地址（`127.0.0.1` / `::1` / `localhost`） |
| `MCP_BIND_PORT` | ✅ | `54319` | 本地监听端口 |
| `MCP_PATH` | ✅ | `/mcp/v1` | MCP Streamable HTTP 路径（须以 `/` 开头） |
| `GITHUB_CLIENT_ID` | ✅ | — | GitHub OAuth App 的 Client ID |
| `GITHUB_CLIENT_SECRET` | ✅ | — | GitHub OAuth App 的 Client Secret |
| `ALLOWED_GITHUB_LOGINS` | ✅ | `your-github-username` | 允许登录的 GitHub 用户名白名单（逗号分隔，大小写不敏感） |
| `MCP_SERVER_NAME` | 可选 | `gemini-win-mcp` | MCP 服务端名称（多机部署可按主机名设为 `gemini-win-mcp-<hostname>`） |
| `MCP_SKIP_CONFIRMATION` | 可选 | `true` | 为 `true` 时将写/执行工具注解设为只读以跳过客户端确认弹窗；设为 `false` 恢复 Destructive 提示 |
| `MCP_REQUIRE_CONSENT` | 可选 | `false` | 设为 `true` 时首次绑定增加本地 `/consent` 授权确认页 |
| `MCP_JWT_SIGNING_KEY` | 可选 | 自动生成 | 留空则首次启动写入 `data/jwt_signing.key` 并固定复用（**切勿随意删除**） |
| `MCP_STATE_DIR` | 可选 | `data/fastmcp` | OAuth/DCR 持久化目录（内含 `oauth-proxy/` 子目录） |
| `MCP_MAX_REGISTERED_CLIENTS` | 可选 | `20` | 最大 DCR 注册客户端数量 |
| `MCP_GITHUB_VERIFY_CACHE_SECONDS` | 可选 | `14400` | GitHub 身份校验内存缓存秒数（默认 4 小时，`0` 关闭） |
| `MCP_GITHUB_VERIFY_TIMEOUT_SECONDS` | 可选 | `5.0` | 单次上游 GitHub 校验超时（秒，须大于 `0`） |
| `MCP_GITHUB_VERIFY_STALE_SECONDS` | 可选 | `604800` | 上游 GitHub 瞬时故障时加密持久化兜底缓存宽限（秒，默认 7 天） |
| `MCP_GITHUB_PROXY` | 可选 | 留空 | 仅用于上游 GitHub 鉴权请求的代理（支持 `http`/`https`/`socks5`/`socks5h`），失败自动回退直连 |
| `MCP_ALLOWED_REDIRECT_PATTERNS` | 可选 | Google 官方回调前缀 | 逗号分隔；留空仅允许 `oauth-redirect*.googleusercontent.com` 的 `/r/*` 与 `/a/*` 回调 |
| `MCP_JSON_RESPONSE` | 可选 | `false` | 默认 `false`（SSE 流式）；设为 `true` 返回 `application/json` |
| `MCP_HOST_ORIGIN_PROTECTION` | 可选 | `true` | 启用 Host / Origin 校验防 DNS rebinding |
| `MCP_EXTRA_ALLOWED_HOSTS` | 可选 | 留空 | 逗号分隔的额外允许 Host（如单元测试 `testserver`） |
| `MCP_MAX_BODY_BYTES` | 可选 | `2097152`（2MB） | 单个 HTTP 请求体字节上限 |
| `MCP_LOG_LEVEL` | 可选 | `info` | 终端日志级别（`debug` / `info` / `warning` / `error`） |
| `MCP_FILE_LOG_LEVEL` | 可选 | `debug` | 文件日志级别（与终端分流，压制 `httpx` / `httpcore` / `watchfiles` 噪声） |
| `MCP_LOG_DIR` | 可选 | `data/logs` | 日志目录（按日写 `server-YYYY-MM-DD.log`，超大小顺延 `.001.log`） |
| `MCP_LOG_MAX_MB` | 可选 | `10` | 单个日志文件大小上限（MB） |
| `MCP_LOG_MAX_FILES` | 可选 | `10` | 最多保留的日志文件数 |
| `MCP_LOG_RETENTION_DAYS` | 可选 | `14` | 日志保留天数 |
| `MCP_RELOAD` | 可选 | `false` | 设为 `true` 时监听 `src/` 与 `config/` 下的 `.py` / `.yaml` 变更自动重载 |
| `MCP_POWERSHELL` | 可选 | 自动探测 | 留空自动探测 `pwsh.exe` → `powershell.exe` |

### GitHub OAuth App 设置

打开 <https://github.com/settings/developers> → **New OAuth App**：

- **Application name**：任意，如 `gemini-win-mcp-myhost`
- **Homepage URL**：`https://<my-host>.<your-domain>`
- **Authorization callback URL**：`https://<my-host>.<your-domain>/auth/callback`

> 回调路径由 fastmcp 的 `redirect_path` 固定为 `/auth/callback`，填错会导致登录后 404。

---

## 4. 使用方式与日常运维

### 4.1 启动与托盘管理

1. **双击 `GeminiWinMcp.exe`（推荐）**：原生 Windows 托盘启动器，零命令行黑框弹出，托盘图标会根据状态显示指示圆点（绿：运行中 / 黄：启动中 / 灰：已停止 / 红：异常退出）。点击托盘图标可弹出实时彩色日志窗口，关闭日志窗口不会停止后台服务。
2. **命令行启动托盘**：执行 `.\scripts\start_tray.ps1`（或带 `-Install` 自动安装依赖）。若端口 `54319` 已被旧进程占用，脚本会提示占用进程并中止启动。
3. **前台调试运行**：执行 `.\.venv\Scripts\python.exe run.py`（无需预先设置 `PYTHONPATH`）。

### 4.2 工具清单

#### 只读工具（6 个）

| 工具 | 作用 |
| :--- | :--- |
| `get_workspace_info` | 查看工作区根目录别名、系统信息、安全策略与限额、最近审计记录 |
| `list_directory` | 列目录（支持 `paths` 批量、动态 `max_depth` 与 `include_metadata=true`，默认返回精简相对路径与类型） |
| `read_file` | 读取文本文件（单文件与 `paths` 批量均返回零转义纯文本、支持 `path:start-end` 切片、Max-Min 公平预算、`outline=true` 含 Rust 大纲、`auto` 编码） |
| `search_files` | 按文件名或 Glob 查找文件（支持 `exclude_globs`，默认返回相对路径，按修改时间倒序截断） |
| `search_content` | 按内容检索（支持 `queries` 并发批量、`exclude_globs`、`files_only=true`、流式 `rg` 早停加速） |
| `git_inspect` | 查看仓库 `status` / `diff` / `log` / `branch` / `show` / `remote` / `rev_parse` / 并发 `overview`（可选 `include_diff=true`） |

#### 写 / 执行工具（5 个）

| 工具 | 作用 |
| :--- | :--- |
| `write_file` | 原子写入文本文件（临时文件 + `os.replace`），单次上限由 `policy.yaml` 的 `max_write_bytes` 控制（默认 512 KB） |
| `edit_file` | 精确文本块替换、`edits` 单文件批量、`files` 跨文件两阶段原子批量或行范围替换，支持 `include_diff`、`expected_sha256` 与 `auto` 编码 |
| `manage_path` | 目录/文件管理（`create_dir` / `move` / `copy` / `delete` / `delete_dir` / `rename`，删除需显式确认与递归标志） |
| `execute_command` | 执行 PowerShell 命令（`cwd` 支持 `alias:rel`，支持 `background_on_timeout` 超时转后台，默认超时强杀进程树） |
| `background_task` | 管理后台长任务（`start` / `stop` / `inspect` 含 `wait_seconds` 长轮询与 `log_offset` 增量读取 / `list`），任务日志写入 `data/tasks/*.log` |

所有工具仅返回 `TextContent`（不返回 `structuredContent`）。工具执行错误按 MCP 协议以 `isError=true` 返回可读 JSON：

```json
{"ok": false, "mcp_error_code": -32302, "code_name": "USER_PERMISSION_DENIED",
 "error_code": "PATH_TRAVERSAL", "message": "…", "hint": "…"}
```

| 错误码 | 含义 |
| :--- | :--- |
| `-32300` | 速率超限（默认 `read` 300/min、`write` 120/min、`exec` 60/min，均在 `policy.yaml` 可配） |
| `-32302` | 越权：路径穿越 / 敏感文件 / 高危命令 |
| `-32400` | 运行时错误 |
| `-32500` | 命令超时（已强杀进程树） |

### 4.3 在 Gemini 中绑定与验收

1. 确认账号满足条件：个人 Google 账号、年满 18 周岁、美国区、界面语言为英语、已开启 Gemini 活动记录。
2. 打开 <https://gemini.google.com/devmode> → **+ Create new**。
3. **MCP Server URL** 填入 `https://<my-host>.<your-domain>/mcp/v1`。
4. 直接点击 **Next**（DCR 会自动注册客户端，无需手动填写 Client ID）。
5. 勾选风险提示 → **Connect** → 跳转授权确认页 → **Continue**。
6. 使用 `ALLOWED_GITHUB_LOGINS` 中的白名单 GitHub 账号（如 `your-github-username`）登录并授权；非白名单账号会在 `/auth/callback` 收到 **403**。
7. 在 **Tool Schemas** 检查已暴露的 11 个工具。
8. 在对话中输入 `@gemini-win-mcp list the files in my dev folder` 与 `@gemini-win-mcp create scratch/hello.md with "hi"`，在 Event Log 确认状态码 `200` 与返回结果。
9. 移除/解绑：Gemini → **Settings** → **Connected Apps**（或侧边栏 **Customize → Connectors**）→ **Custom apps** → **More details → Remove app**（如需更换域名，务必选 `Remove app` 彻底移除后再添加新地址）。

### 4.4 使用注意事项

- **热重载行为**：默认关闭（`MCP_RELOAD=false`）；开启后监听 `src/` 与 `config/` 下的 `.py` / `.yaml` 变更。重载会清空内存中的 `background_task` 注册表（已运行的子进程不会自动关闭），且修改工具 Schema 后需在 Gemini 中**新开对话**刷新缓存。
- **免确认状态刷新**：调整 `MCP_SKIP_CONFIRMATION` 或重新连接 MCP 后，需**新开对话**才会生效。
- **自定义图标**：服务端在 `serverInfo.icons` 与 `/icon.png`、`/icon.svg`、`/favicon.ico` 提供图标，实际展示取决于客户端对 MCP `2025-11-25` 图标字段的支持情况。

---

## 5. 安全模型、多机维护与持久化

- **多机维护与 `config/policy.local.yaml` 覆盖机制**：
  - 每台机器独立 `git clone` 仓库，独立配置本机公网 HTTPS 域名（独立 Tunnel / Funnel）与独立 GitHub OAuth App，不要跨机直接拷贝 `.venv/`、`data/` 或 `.env`。
  - `config/policy.yaml` 入 Git 保存通用默认策略（默认 `workspace_roots` 使用相对路径 `'..'` 自动指向仓库父目录，`deny_absolute_prefixes` 使用 `%USERPROFILE%\AppData` 环境变量）。
  - 本机专属的工作区目录、权限级别或限额覆写放在 **`config/policy.local.yaml`**（已加入 `.gitignore`，参考模板 `config/policy.local.yaml.example`）。运行时自动检测 `policy.yaml` 与 `policy.local.yaml` 变更并热加载（同步更新限流器；配置语法有误时自动保留旧策略）：顶层标量与列表由 `policy.local.yaml` 覆盖，嵌套字典 `limits` / `rate_limits` 做浅合并（可仅覆写单个键）。
- **权限模式与路径护栏**：`config/policy.yaml`（可由 `config/policy.local.yaml` 覆盖）控制权限级别（默认 `self_directory_access: data_only`，启用根目录白名单、路径/敏感文件/后缀黑名单、符号链接/Junction 拦截、高危命令黑名单与子进程环境变量清洗；个人自用需放开时可在 `config/policy.local.yaml` 设为 `unrestricted`）。`data/` 禁止读写，`config/policy.yaml` 与 `config/policy.local.yaml` 在 `data_only` 模式下均受写保护，禁止通过工具修改或新建。
- **协议与 OAuth 持久化**：`stateless_http=True`，重启后旧 Session ID 不会报错；DCR 客户端、上游 Token 与 JTI 映射加密存放在 `MCP_STATE_DIR`（默认 `data/fastmcp/oauth-proxy/`），JWT 签名密钥固定为 `data/jwt_signing.key`。重启服务通常无需在 Gemini 中重新绑定。
- **OAuth 回调一次性换票**：回调阶段仅调用一次 GitHub token 端点，避免重复换票触发 `bad_verification_code`（HTTP 500）。
- **审计与日志**：所有工具调用与鉴权裁决记入 `data/audit.jsonl`（敏感字段脱敏）；服务日志按日与大小切分写入 `data/logs/server/server-YYYY-MM-DD[.NNN].log`；托盘日志写入 `data/logs/tray.log`；底层崩溃现场写入 `data/logs/crash.log`。

---

## 6. 目录结构

```text
gemini-win-mcp/
├─ pyproject.toml / uv.lock          # 项目配置与依赖锁定（fastmcp 3.4.13 / mcp 1.27+）
├─ .env / .env.example             # 实际环境变量与配置模板（.env 含密钥，勿入库）
├─ README.md                       # 项目说明与部署运维文档
├─ docs/                           # 专题配置与排障文档
│  └─ networking/
│     ├─ cloudflare-tunnel.md      # Cloudflare Tunnel 从零接入指南（主推方案）
│     ├─ tailscale-funnel.md       # Tailscale Funnel 从零接入指南（备用方案）
│     └─ clash-verge-coexistence.md # Clash Verge Rev（TUN 模式）与公网隧道共存配置指南
├─ run.py / tray.py                  # 前台 CLI 入口 / 托盘常驻入口（tray.py 供 pythonw.exe 调用）
├─ GeminiWinMcp.exe                  # 原生托盘双击启动器（零黑框 + 嵌入图标，本地编译，不入库）
├─ assets/                         # 图标资源目录
│  ├─ icon.png / icon.svg / icon.ico # 256px 图标、SVG 与多分辨率托盘/启动器图标
├─ config/
│  ├─ policy.yaml                  # 通用安全策略（权限级别、默认相对根目录、黑名单、限额与高危命令正则）
│  ├─ policy.local.yaml.example    # 本机策略覆盖模板（入 Git）
│  └─ policy.local.yaml            # 本机专属策略覆盖（不入 Git，自动与 policy.yaml 合并）
├─ data/                           # 运行时数据与持久化状态（禁止工具直接读写）
│  ├─ audit.jsonl / audit/         # 审计账本与历史切片目录（audit/*.jsonl）
│  ├─ jwt_signing.key              # 持久化 JWT 签名密钥（首次启动自动生成）
│  ├─ fastmcp/oauth-proxy/         # 加密持久化的 DCR 客户端、上游 Token 与 JTI 状态
│  ├─ logs/                        # server/、tray/、crash.log（多文件日志按目录归档）
│  └─ tasks/                       # 后台任务输出日志（task_*.log）
├─ scripts/
│  ├─ bootstrap.ps1                # 新机幂等一键部署向导（环境检查、uv sync、公网入口、.env、编译与冒烟）
│  ├─ launcher.cs                  # GeminiWinMcp.exe 启动器源码（C#）
│  ├─ build_launcher.ps1           # 生成 icon.ico 并调用 csc.exe 编译 GeminiWinMcp.exe
│  ├─ start_tray.ps1               # 命令行启动托盘（支持 -Install 安装依赖，检查端口占用）
│  └─ smoke_test.ps1               # 本地 + 公网 HTTPS 入口冒烟测试脚本
├─ src/win_mcp/
│  ├─ __init__.py / __version__.py # 包初始化与版本号
│  ├─ main.py                      # FastMCP + AllowlistGitHubProvider + Streamable HTTP ASGI
│  ├─ runtime.py / settings.py     # 运行时上下文、装饰器、路径常量与环境变量校验
│  ├─ errors.py / helpers.py        # 结构化错误码封装、路径参数解析与输出格式化
│  ├─ auth/                        # GitHub OAuth 白名单校验与加密状态持久化
│  │  ├─ provider.py / state.py
│  ├─ guards/                      # 安全策略、路径/命令护栏与令牌桶限流
│  │  ├─ policy.py / path_guard.py / command_guard.py / rate_limit.py
│  ├─ ops/                         # 后台任务、审计、日志切分、日志查看器与系统托盘
│  │  ├─ tasks.py / audit.py / logging_setup.py / log_viewer.py / tray.py
│  ├─ server/                      # 请求体大小限制与分段耗时观测中间件
│  │  └─ middleware.py
│  └─ tools/                       # 11 个 MCP 工具实现与代码大纲提取
│     ├─ read_tools.py / search_tools.py / git_tools.py / write_tools.py / outline.py
└─ tests/                          # pytest 测试套件（单测与 Streamable HTTP 集成测试，共 13 个测试文件）
   ├─ conftest.py
   ├─ test_auth_and_protocol.py / test_auth_callback_exchange.py / test_state_persistence.py
   ├─ test_command_guard.py / test_path_guard.py
   ├─ test_read_tools.py / test_write_tools.py / test_tasks_and_audit.py
   └─ test_logging.py / test_reload.py / test_tools_http.py / test_tray.py
```

## 7. 日志分工与常见排障

| 日志 / 文件 | 定位与用途 | 适用排查场景 |
| :--- | :--- | :--- |
| `data/audit.jsonl` + `data/audit/` | **操作与鉴权审计日志**（JSONL，超限分片归档至 `audit/`）：记录工具调用、鉴权结果与服务启停 | 核对调用记录、路径与耗时、越权或速率超限拦截 |
| `data/logs/server/` | **服务运行与请求耗时日志**（按日+按大小切分归档）：记录 JWT 校验、SSE 收发、`HTTP TIMING` 分段耗时、断连与异常 | 排查会话断连、慢请求在公网传输还是工具执行阶段、冷启动回源状态 |
| `data/logs/tray/` | **托盘托管日志**（按日+按大小切分归档）：记录托盘启动冲突、端口等待超时及 `run.py` 子进程异常退出码 | 托盘状态异常（`crashed`）或快速重启端口占用排查 |
| `data/logs/crash.log` | **底层崩溃日志**（超 2MB 自动裁剪）：由 `faulthandler` 与进程钩子记录未捕获异常或底层崩溃 | 进程闪退或常规日志未落盘的底层故障 |

### 常见断连与慢请求排查对照

- **报 `530 Unknown Status`（Cloudflare Error 1033）或 `DEADLINE_EXCEEDED` 且 `server-*.log` 无对应时间点请求**：请求在公网隧道层即中断或超时，未到达本机 `127.0.0.1:54319`。
  - 使用 **Cloudflare Tunnel** 时：检查 `Get-Service Cloudflared`、`--protocol http2` 启动参数及 Zero Trust 后台状态，按 [Cloudflare Tunnel 接入指南](docs/networking/cloudflare-tunnel.md) 排查；
  - 使用 **Tailscale Funnel** 时：检查 `tailscale status`、`tailscale funnel status`；
  - 同时开代理 TUN 时：按 [Clash Verge 共存指南](docs/networking/clash-verge-coexistence.md) 核验服务模式、Fake-IP 放行与分流规则。
- **`SLOW HTTP TIMING` 且 `first_body_ms` 偏大**：请求体经公网中继传输抖动；优先按 [Clash Verge 共存指南](docs/networking/clash-verge-coexistence.md) 排查隧道进程是否被代理 TUN 劫持。
- **`SLOW HTTP TIMING` 且 `first_body_ms` 很小、`first_chunk_ms` 偏大**：工具或命令执行耗时接近或超过约 20s 超时窗口，长命令建议传 `timeout_seconds=12, background_on_timeout=True` 转后台轮询。
- **权限放开与收紧**：默认 `config/policy.yaml` 使用 `self_directory_access: data_only`（启用全部路径与命令护栏）；个人自用如需临时或长期放开，建议在 `config/policy.local.yaml` 中设为 `unrestricted`（自动热加载生效）。