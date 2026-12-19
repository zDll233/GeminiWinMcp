# Cloudflare Tunnel 从零接入指南（主推方案）

适用环境：Windows 11 + Cloudflare Zero Trust Tunnel（`cloudflared`）+ `gemini-win-mcp`（本地回环 `127.0.0.1:54319`）。

> **为什么作为首选公网入口**：Cloudflare Tunnel 基于纯出站 TCP（`--protocol http2`）建立 4 条高可用长连接至全球 Anycast 边缘节点，不创建第二块虚拟网卡，延迟与抗丢包能力显著优于经 DERP 中继的 Tailscale Funnel，且支持自有域名与边缘可观测性（Live logs / WAF）。

---

## 1. 前置准备

1. **一个托管在 Cloudflare DNS 的域名**（免费套餐即可，如 `example.com` 或已切换 NS 至 Cloudflare 的免费子域名）。
   - 若尚未托管：登录 Cloudflare Dashboard（`dash.cloudflare.com`）→ **Add a domain** → 按提示在域名注册商处修改 NS 记录，等待状态变为 **Active**。
2. **已开通 Cloudflare Zero Trust**（`one.dash.cloudflare.com`，Free 套餐免费支持最多 1,000 条 Tunnel）。
3. **多机隔离原则**：每台 Windows 主机使用**独立 Tunnel + 独立子域名 + 独立 GitHub OAuth App**（例如主机 A 用 `<host-a>.<your-domain>`，主机 B 用 `<host-b>.<your-domain>`），切勿跨机共用同一个 Tunnel Token。

---

## 2. Cloudflare 控制台：创建 Tunnel 与公网路由

### 2.1 创建 Tunnel 并获取 Token

1. 打开 Cloudflare Zero Trust（`one.dash.cloudflare.com`）→ **Networking → Tunnels** → **+ Create a tunnel**。
2. Connector 类型选择 **Cloudflared**，名称建议按主机名区分（例如 `win-mcp-myhost`），点击 **Save tunnel**。
3. 在安装引导页选择 **Windows → 64-bit**，复制命令中的 `<TUNNEL_TOKEN>`（形如 `eyJh...`）备用。

### 2.2 配置 Published Application 路由

进入该 Tunnel 的 **Routes** 标签页 → **+ Add route**（或 **Published application routes**），按如下填写：

| 字段 | 填写值 | 说明 |
| :--- | :--- | :--- |
| **Subdomain** | `<my-host>` | 按主机名自定义 |
| **Domain** | `<your-domain>` | 下拉选择已托管在 Cloudflare 的域名 |
| **Path** | 留空 | 代理全路径（覆盖 `/mcp/v1`、`/auth/callback`、`/.well-known/*`、`/healthz`） |
| **Service Type** | `HTTP` | 本机回环通信无需 TLS |
| **Service URL** | `127.0.0.1:54319` | 与 `.env` 中的 `MCP_BIND_HOST:MCP_BIND_PORT` 一致 |

保存后确认 Cloudflare DNS 中已自动生成 `<my-host>.<your-domain>` 指向 `<tunnel-id>.cfargotunnel.com` 的 proxied CNAME 记录。

---

## 3. 本机安装 `cloudflared` 并注册 Windows 服务

以下所有命令均需在 **以管理员身份运行的 PowerShell** 中执行。

### 3.1 安装 `cloudflared`

```powershell
winget install --id Cloudflare.cloudflared -e
```

（也可直接下载 Zero Trust 页面提供的 `cloudflared-windows-amd64.msi` 安装。安装完成后如当前终端未识别 `cloudflared.exe`，请重新打开一个管理员 PowerShell。）

验证可执行文件与版本：

```powershell
Get-Command cloudflared.exe | Select-Object Name, Source
cloudflared.exe --version
```

### 3.2 注册 Windows 服务（避坑：清理残留 EventLog 注册表键）

> **Windows 已知坑点**：如果此前安装并手动 `sc.exe delete Cloudflared` 删除过服务，残留的 EventLog 注册表项会导致重新执行 `cloudflared.exe service install` 时输出 `Cannot install event logger: ... registry key already exists` 并静默回滚，导致服务看似“已安装”实则不存在。重装前务必先执行下方清理步骤。

```powershell
# 1. 若曾安装过旧服务，先彻底清理（新机执行也完全安全）
Stop-Service Cloudflared -Force -ErrorAction SilentlyContinue
sc.exe delete Cloudflared 2>$null
Get-Process cloudflared -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-Item -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\Cloudflared' -Recurse -Force -ErrorAction SilentlyContinue

# 2. 使用本机专属 Token 注册服务（替换为第 2 步复制的真实 Token）
$token = '<TUNNEL_TOKEN>'
cloudflared.exe service install $token
```

---

## 4. 强制启用 `--protocol http2`（关键）

`cloudflared` 默认优先使用 QUIC（UDP 7844），在国内宽带 UDP QoS 或代理软件 TUN 模式下极易掉线或呈现服务 `Running` 但后台 `Down` 的假活状态。必须强制切为纯 TCP 的 **`--protocol http2`**：

```powershell
$regPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\Cloudflared'
$img = (Get-ItemProperty -Path $regPath -Name ImagePath).ImagePath
if ($img -notmatch '--protocol\s+http2') {
    $img = $img -replace '(\s+tunnel\s+)', '$1--protocol http2 '
    Set-ItemProperty -Path $regPath -Name ImagePath -Value $img
}
Restart-Service Cloudflared

# 核对服务状态与启动命令行（自动脱敏 --token）
Get-Service Cloudflared | Select-Object Name, Status, StartType
(Get-ItemProperty -Path $regPath -Name ImagePath).ImagePath -replace '(--token\s+)\S+','$1***'
```

预期输出中 `Status` 为 `Running`、`StartType` 为 `Automatic`，且 `ImagePath` 包含 `tunnel --protocol http2 run`（后续参数可能是 `--token ***` 或 `--token-file C:\ProgramData\cloudflared\token`）。

---

## 5. 与代理软件（Clash Verge Rev TUN 模式）共存

如果本机同时运行 Clash Verge Rev 并开启 **TUN 模式**，未做分流隔离时 `argotunnel.com` 会被解析为 Fake-IP（`198.18.x.x`），导致隧道直接报错 `TLS handshake with edge error: EOF` 无法上线。

必须完成以下要点（完整 `Script.js` 与步骤见 [Clash Verge Rev（TUN 模式）共存配置指南](clash-verge-coexistence.md)）：

1. Clash Verge 开启 **服务模式（Service Mode）**（`Cloudflared` 服务以 `SYSTEM` 权限运行，未开服务模式会导致 `PROCESS-NAME` 规则静默失效）。
2. 在全局扩展脚本 `Script.js` 中对 `cloudflared.exe` 及 `argotunnel.com` / `cftunnel.com` 配置 `DIRECT`、`sniffer.skip-domain` 和 `dns.fake-ip-filter`。
3. 重载配置并在 **连接** 页点击 **关闭全部连接**，然后执行 `Restart-Service Cloudflared`。

---

## 6. 关联 `gemini-win-mcp` 与 GitHub OAuth

1. **GitHub OAuth App**（`github.com/settings/developers` → **New OAuth App**）：
   - **Homepage URL**：`https://<my-host>.<your-domain>`
   - **Authorization callback URL**：`https://<my-host>.<your-domain>/auth/callback`
2. **修改项目 `.env`**（或运行 `.\scripts\bootstrap.ps1 -Ingress cloudflare`）：
   - `MCP_BASE_URL=https://<my-host>.<your-domain>`（末尾不要斜杠）
   - `MCP_SERVER_NAME=gemini-win-mcp-myhost`
   - 填入对应的 `GITHUB_CLIENT_ID` 与 `GITHUB_CLIENT_SECRET`
3. **重启服务**：重启根目录的 `GeminiWinMcp.exe`（或 `.\scripts\start_tray.ps1`）。
4. **Gemini 网页端接入**：
   - 如系从旧域名迁移，先进入 Gemini 的 **Settings → Connected Apps**（或侧边栏 **Customize → Connectors**）→ 找到旧 MCP → **More details → Remove app** 彻底移除（仅关开关或 Disconnect 不会删除条目）。
   - 添加新 Custom App，MCP Server URL 填 `https://<my-host>.<your-domain>/mcp/v1`，完成 GitHub OAuth 授权后**新开一个对话**测试调用。

---

## 7. 验收与常见排障

### 7.1 一键验收命令

```powershell
# 1. 确认服务运行中且已建立 4 条 7844 TCP 长连接
Get-Service Cloudflared | Select-Object Name, Status, StartType
$cfPid = (Get-Process cloudflared -ErrorAction SilentlyContinue).Id
Get-NetTCPConnection -OwningProcess $cfPid -ErrorAction SilentlyContinue |
  Where-Object State -eq 'Established' |
  Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort | Format-Table -AutoSize

# 2. 检查公网健康接口（替换为你的真实域名）
curl.exe -i https://<my-host>.<your-domain>/healthz

# 3. 运行项目完整冒烟测试（同时验证本地回环与公网 HTTPS 入口）
.\scripts\smoke_test.ps1
```

> **关于 `LocalAddress` 显示 `198.18.0.1` 的说明**：只要 `RemoteAddress` 是 Cloudflare 真实边缘公网 IP（`198.41.192.x` / `198.41.200.x:7844`，而非 `198.18.x.x`），即表明 Fake-IP 放行与 `DIRECT` 规则已生效，可稳定工作。若希望连重启 Clash 时也不触发瞬断，可在 Clash GUI 的 `tun.route-exclude-address` 中额外加入 `198.41.192.0/24` 与 `198.41.200.0/24`。

### 7.2 常见故障对照表

| 现象 | 常见根因 | 处理方式 |
| :--- | :--- | :--- |
| 公网返回 **530 Unknown Status**（Error 1033），后台显示 `Down` / `Inactive` | `Cloudflared` 服务未运行、未加 `--protocol http2`，或 `service install` 因残留 EventLog 键静默失败 | 按第 3.2 节删除 `EventLog\Application\Cloudflared` 键后重装服务，按第 4 节注入 `--protocol http2` |
| 前台测试报 `TLS handshake with edge error: EOF` 且日志中 `ip=198.18.x.x` | Clash/Mihomo TUN 将 `argotunnel.com` 解析为 Fake-IP 或拦截了 TLS | 按 [Clash 共存指南](clash-verge-coexistence.md) 开启服务模式、配置 `fake-ip-filter` 与 `DIRECT`、关闭旧连接并重启服务 |
| 后台显示 `Healthy`，但公网返回 **502 Bad Gateway** | 隧道链路正常，但本机 `127.0.0.1:54319` 未监听 | 启动或重启 `GeminiWinMcp.exe`，并用 `.\scripts\smoke_test.ps1 -LocalOnly` 确认本地服务正常 |
| 切换域名后旧会话调用报工具不存在 | Gemini 旧会话仍缓存旧连接上下文 | 确认已通过 `More details → Remove app` 删除旧条目并重新绑定，随后**新开会话**测试 |

前台实时诊断命令（当服务状态异常、需要直接看 `cloudflared` 详细输出时）：

```powershell
Stop-Service Cloudflared -ErrorAction SilentlyContinue
cloudflared.exe tunnel --protocol http2 run --token <TUNNEL_TOKEN>
# 观察日志定位问题后按 Ctrl+C 停止，再 Start-Service Cloudflared 交回后台服务
```
