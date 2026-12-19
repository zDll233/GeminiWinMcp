# Tailscale Funnel 从零接入指南（备用方案）

适用环境：Windows 11 + Tailscale Funnel + `gemini-win-mcp`（本地回环 `http://127.0.0.1:54319`）。

> **方案定位**：Tailscale Funnel 无需自备域名，自动提供 `https://<host>.<tailnet>.ts.net` 域名与 TLS 证书，部署最快，适合作为 **Cloudflare Tunnel 的灾备公网入口**。但 Funnel 流量强制经 DERP 中继转发且引入第二块虚拟网卡，延迟波动与代理 TUN 共存复杂度高于 Cloudflare Tunnel；日常推荐优先使用 [Cloudflare Tunnel 接入指南](cloudflare-tunnel.md)。

---

## 1. 安装并登录 Tailscale

在 PowerShell 中安装 Tailscale（或从 `tailscale.com/download` 下载安装包）：

```powershell
winget install --id Tailscale.Tailscale -e
```

安装完成后通过托盘图标或命令行登录你的 Tailscale 账号：

```powershell
tailscale up
tailscale status
```

记录当前节点的 MagicDNS 完整域名（形如 `<my-host>.<tailnet>.ts.net`）。

---

## 2. 在 Tailscale 管理台开启 MagicDNS、HTTPS 与 Funnel 权限

登录 Tailscale Admin Console（`login.tailscale.com/admin`）：

1. **开启 MagicDNS 与 HTTPS 证书**：
   - 进入 **DNS** 页面，确认 **MagicDNS** 已开启。
   - 向下找到 **HTTPS Certificates**，点击 **Enable HTTPS**。
2. **确认 ACL 允许当前节点使用 Funnel**：
   - 进入 **Access Controls**，确认 `nodeAttrs` 中允许目标设备（或 `autogroup:member`）使用 `funnel` 属性（默认允许端口为 `443` / `8443` / `10000`）：

```json
"nodeAttrs": [
  {
    "target": ["autogroup:member"],
    "attr": ["funnel"]
  }
]
```

---

## 3. 启用公网 Funnel 映射

将本机回环端口 `54319` 映射到公网 `https://<my-host>.<tailnet>.ts.net`：

```powershell
# 后台常驻开启 Funnel（代理至 http://127.0.0.1:54319）
tailscale funnel --bg 54319

# 查看当前 Funnel 状态，确认出现 "(Funnel on)" 与 "proxy http://127.0.0.1:54319"
tailscale funnel status
```

> 首次启用时，Tailscale 会自动向 Let's Encrypt 申请证书，通常需等待 10–30 秒公网 HTTPS 方可访问。

---

## 4. 与代理软件（Clash Verge Rev TUN 模式）共存

若本机同时开启 Clash Verge Rev **TUN 模式**，必须对 Tailscale 做路由层与规则层隔离，否则极易出现 `DEADLINE_EXCEEDED`、`first_body_ms` 飙升至 `400ms+` 或无 IPv6 宽带下的 `TLS over IPv6: EOF` 卡死。

核心要求（完整 `config.yaml`、`Script.js` 与验收命令请参见 [Clash Verge Rev（TUN 模式）共存配置指南](clash-verge-coexistence.md)）：

1. Clash Verge 开启 **服务模式（Service Mode）**。
2. 在 GUI **TUN 路由排除地址** 中添加 `100.64.0.0/10` 与 `fd7a:115c:a1e0::/48`；无公网 IPv6 宽带时关闭 GUI 的 **IPv6** 开关。
3. 在全局扩展脚本 `Script.js` 中放行 `tailscaled.exe` 与 `tailscale.com` / `tailscale.io` / `ts.net`（含 `sniffer.skip-domain` 与 `dns.fake-ip-filter`）。
4. 重载 Clash 配置、关闭全部连接并执行 `Restart-Service Tailscale -Force`。

---

## 5. 关联 `gemini-win-mcp` 与 GitHub OAuth

可直接运行新机向导自动探测 `DNSName` 与 Funnel 状态：

```powershell
.\scripts\bootstrap.ps1 -Ingress tailscale
```

或手动完成以下三步：

1. **GitHub OAuth App**（`github.com/settings/developers` → **New OAuth App**）：
   - **Homepage URL**：`https://<my-host>.<tailnet>.ts.net`
   - **Authorization callback URL**：`https://<my-host>.<tailnet>.ts.net/auth/callback`
2. **修改 `.env`**：
   - `MCP_BASE_URL=https://<my-host>.<tailnet>.ts.net`（末尾不要斜杠）
   - `MCP_SERVER_NAME=gemini-win-mcp-myhost`
   - 填入对应的 `GITHUB_CLIENT_ID` 与 `GITHUB_CLIENT_SECRET`
3. **重启 `GeminiWinMcp.exe`**，在 Gemini Custom App 中填入 `https://<my-host>.<tailnet>.ts.net/mcp/v1` 并完成授权。

---

## 6. 验收命令

```powershell
# 1. 检查 Tailscale 节点、DERP 连通性与 Funnel 状态
tailscale status
tailscale netcheck
tailscale funnel status

# 2. 检查公网健康检查与完整冒烟测试（替换为你的真实域名）
curl.exe -i https://<my-host>.<tailnet>.ts.net/healthz
.\scripts\smoke_test.ps1
```

---

## 7. 关闭 Funnel 与停用本地服务（保留安装以便随时回切）

当你切换到 Cloudflare Tunnel、希望收窄公网暴露面或暂时停用 Tailscale，但保留客户端以便后续快速恢复作为备份时：

```powershell
# 1. 清除所有 Funnel / Serve 公网映射
tailscale funnel reset

# 2. 断开本机 Tailnet 连接并关闭托盘界面
tailscale down
Get-Process tailscale-ipn -ErrorAction SilentlyContinue | Stop-Process -Force

# 3. 验证已清空且停止
tailscale funnel status   # 预期输出: No serve config
tailscale status          # 预期输出: Tailscale is stopped.
```

如希望连后台 `Tailscale` 系统服务也完全停止且不随开机自启，可在 **管理员 PowerShell** 中执行：

```powershell
Stop-Service Tailscale -Force
Set-Service Tailscale -StartupType Manual
```

需要重新启用作为备用入口时，只需执行：

```powershell
# 管理员 PowerShell 启动服务（如曾手动停止）
Start-Service Tailscale

# 恢复连接与 Funnel 映射
tailscale up
tailscale funnel --bg 54319
```
