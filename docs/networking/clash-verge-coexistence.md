# Clash Verge Rev（TUN 模式）与公网隧道共存配置指南

适用环境：Windows 11 + Clash Verge Rev（v2.5+ / Mihomo v1.19+）+ **Cloudflare Tunnel**（主推）和/或 **Tailscale Funnel**（备用），为 `gemini-win-mcp` 提供稳定公网 HTTPS 入口。

---

## 1. 常见症状与根因

### 1.1 Cloudflare Tunnel 侧常见冲突

1. **Fake-IP 劫持导致 TLS 握手 `EOF`（后台显示 `Inactive` / `Down`，访问报 `530`）**
   - 未将 `argotunnel.com` / `cftunnel.com` 加入 `dns.fake-ip-filter` 与 `sniffer.skip-domain` 时，`region1.v2.argotunnel.com` 会被解析到 Clash 的 Fake-IP 段（`198.18.x.x`），`cloudflared` 发起 TLS 握手即刻报 `TLS handshake with edge error: EOF`。
2. **未开启服务模式导致 `SYSTEM` 进程规则静默失效**
   - 前台命令行运行 `cloudflared.exe` 时归属当前登录用户，而注册为 Windows 服务（`Cloudflared`）后以 `SYSTEM` 权限运行。若 Clash Verge 未开启 **服务模式（Service Mode）**，普通权限内核无法识别 `SYSTEM` 进程名，`PROCESS-NAME,cloudflared.exe,DIRECT` 会静默失效。
3. **默认 QUIC（UDP 7844）在 TUN / NAT 下假活**
   - 未给 `Cloudflared` 服务注入 `--protocol http2` 时，UDP 7844 在代理 TUN 或运营商 UDP QoS 下易断流。
4. **`LocalAddress = 198.18.0.1` 是否正常？**
   - 只要 `RemoteAddress` 是 Cloudflare 真实边缘 IP（`198.41.192.x` / `198.41.200.x:7844`，**不是** `198.18.x.x`），`LocalAddress` 为 `198.18.0.1` 是**正常现象**：流量经过 TUN 后由 Mihomo `gvisor` 命中 `DIRECT` 再从物理网卡直出。由于 `cloudflared --protocol http2` 是纯出站 TCP 长连接，无需 P2P 打洞，性能几乎无损；如希望连重启 Clash 时也不瞬断，可在 `tun.route-exclude-address` 中补充 Cloudflare Tunnel 固定边缘网段。

### 1.2 Tailscale / Funnel 侧常见冲突

当本机同时开启 Clash Verge **TUN 模式** 与 Tailscale 时，若未做完整隔离，常表现为 Gemini 报 `DEADLINE_EXCEEDED`、`first_body_ms` 抖动到 `400–500ms+`，或 `tailscale debug derp` 出现 `TLS over IPv6: EOF` 卡死：

1. **TUN 路由抢占默认出口（`0.0.0.0/0`）**
   - `tun.route-exclude-address` 为空时，Mihomo 注入 `0.0.0.0/0`（Metric 0）默认路由导致 `tailscaled.exe` 绑定至 `198.18.0.1`，经 `gvisor` 重新分配端口人为制造对称 NAT（`MappingVariesByDestIP: true`），破坏 P2P 打洞并引入延迟。
2. **无 IPv6 宽带下的 Happy Eyeballs IPv6 黑洞**
   - 物理网卡无公网 IPv6 但 Clash 开启了 `ipv6: true` / `dns.ipv6: true` 时，Mihomo 会注入虚拟 IPv6 默认路由；`tailscaled` 的 Happy Eyeballs 并发建连会在 `<1ms` 内被本机 `gvisor` IPv6 抢赢，随后命中 `DIRECT` 从无 IPv6 物理网卡发出后立即 `EOF`。
3. **Fake-IP / 嗅探干预与 GUI 字段优先级覆盖**
   - 在 Clash Verge Rev v2.5+ 中，GUI 保存的 `config.yaml` 优先级高于全局扩展脚本；在 `Script.js` 中修改 `config.tun["route-exclude-address"]` 会被 GUI 覆盖并触发「字段被丢弃」警告。

---

## 2. 标准配置步骤

> **前置条件**：在 Clash Verge → **设置** 中启用 **服务模式（Service Mode）**，否则普通权限内核无法识别以 `SYSTEM` 权限运行的 `cloudflared.exe` 与 `tailscaled.exe` 进程，`PROCESS-NAME` 规则会静默失效。

### 2.1 在 Clash Verge GUI 配置 IPv6 与 TUN 排除网段

1. **关闭虚拟 IPv6**（仅当物理宽带无公网 IPv6 时需要）：
   - 打开 Clash Verge → **设置** → 关闭 **IPv6**（对应 `config.yaml` 中的 `ipv6: false`）。
2. **添加 TUN 路由排除地址**：
   - 打开 **设置 → TUN 模式**（点击右侧设置图标）→ 在 **路由排除地址（Route Exclude Address）** 中按需添加：
     - **Tailscale 必选**（跨设备固定保留网段，非个人 IP）：
       - `100.64.0.0/10`（RFC 6598 CGNAT，覆盖 Tailnet IPv4 与 MagicDNS `100.100.100.100`）
       - `fd7a:115c:a1e0::/48`（Tailscale 专属 ULA IPv6 前缀）
     - **Cloudflare Tunnel 推荐**（直连模式 `cloudflaredPolicy: "DIRECT"` 时建议加上，让 `cloudflared` 在内核层彻底绕过 TUN，连重启 Clash 也不瞬断）：
       - `198.41.192.0/24`（Cloudflare Tunnel `region1` / `region2` 边缘网段）
       - `198.41.200.0/24`（Cloudflare Tunnel `region1` / `region2` 边缘网段）

对应生效的 `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\config.yaml` 关键片段如下：

```yaml
ipv6: false
tun:
  stack: gvisor
  auto-route: true
  strict-route: false
  auto-detect-interface: true
  dns-hijack:
  - any:53
  route-exclude-address:
  - 100.64.0.0/10
  - fd7a:115c:a1e0::/48
  # 推荐（直连模式）：让 cloudflared 彻底绕过 TUN 虚拟网卡；若需让 cloudflared 改走代理节点则移除这两条
  - 198.41.192.0/24
  - 198.41.200.0/24
```

> **注意**：若手动编辑 `config.yaml`，必须先完全退出 `clash-verge.exe`，否则退出时 GUI 会将内存配置回写覆盖；同时避免在 `tun:` 下出现重复的 `route-exclude-address` 键。

### 2.2 配置统一全局扩展脚本（`Script.js`）

在 Clash Verge → **订阅** → **全局扩展脚本**（`%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\profiles\Script.js`）中使用以下声明式脚本，同时兼容 Cloudflare Tunnel 与 Tailscale：

- 不在脚本中修改 `config.tun`，避免触发「字段被丢弃」警告；
- 强制开启 `find-process-mode: strict` 保障 `PROCESS-NAME` 规则生效；
- 统一跳过 Cloudflare Tunnel 与 Tailscale 域名的 `sniffer` 嗅探与 `fake-ip` 劫持（兼容 `whitelist` 模式），并关闭 `dns.ipv6`；
- 支持为 `cloudflaredPolicy` / `tailscalePolicy` 分别配置 `DIRECT` 或固定稳定单节点名（节点缺失时自动回退 `DIRECT`）。

```javascript
/**
 * Clash Verge Rev 全局扩展脚本（Mihomo v1.19+）
 * 原则：声明式配置、幂等合并、策略回退保护、零外部依赖
 * 说明：tun.route-exclude-address 由 Clash Verge GUI（config.yaml）托管，避免字段被丢弃警告
 */

const CUSTOM = {
  // Cloudflare Tunnel 出站策略：默认 "DIRECT"；若需改走指定稳定单节点（如 "香港|HK|01"），直接改此处
  // 若目标节点在当前订阅中不存在，会自动安全回退到 "DIRECT"
  cloudflaredPolicy: "DIRECT",

  // Tailscale 出站策略：默认 "DIRECT"；若宽带直连海外 DERP 丢包高，可改为指定稳定单节点名
  tailscalePolicy: "DIRECT",

  // 可选：其他需要优先直连的常用域名
  directDomains: [],

  cloudflared: {
    processes: [
      "cloudflared.exe",
    ],
    domains: [
      "argotunnel.com",
      "cftunnel.com",
    ],
  },

  tailscale: {
    processes: [
      "tailscaled.exe",
      "tailscale-ipn.exe",
      "tailscale.exe",
    ],
    domains: [
      "tailscale.com",
      "tailscale.io",
      "ts.net",
    ],
    // Tailscale 协议规范级保留段，非个人固定 IP
    cidrsV4: ["100.64.0.0/10"],
    cidrsV6: ["fd7a:115c:a1e0::/48"],
  },
};

function prependUnique(base, items) {
  const list = Array.isArray(base) ? base : [];
  const itemSet = new Set(items);
  return [...items, ...list.filter((x) => !itemSet.has(x))];
}

function appendUnique(base, items) {
  const list = Array.isArray(base) ? base : [];
  const existing = new Set(list);
  return [...list, ...items.filter((x) => !existing.has(x))];
}

function resolvePolicy(config, target) {
  if (target === "DIRECT" || target === "REJECT") return target;
  const validNames = new Set([
    ...(config.proxies ?? []).map((p) => p.name),
    ...(config["proxy-groups"] ?? []).map((g) => g.name),
  ]);
  return validNames.has(target) ? target : "DIRECT";
}

function main(config) {
  const cf = CUSTOM.cloudflared;
  const cfPolicy = resolvePolicy(config, CUSTOM.cloudflaredPolicy);
  const cfWildcardDomains = cf.domains.map((d) => `+.${d}`);

  const ts = CUSTOM.tailscale;
  const tsPolicy = resolvePolicy(config, CUSTOM.tailscalePolicy);
  const tsWildcardDomains = ts.domains.map((d) => `+.${d}`);

  const bypassWildcardDomains = [...cfWildcardDomains, ...tsWildcardDomains];

  // 1. 强制进程匹配，保证 PROCESS-NAME 规则不静默失效
  config["find-process-mode"] = "strict";

  // 2. 域名嗅探豁免，避免 sniffer 干预 Cloudflare Tunnel 与 Tailscale 隧道
  if (config.sniffer?.enable) {
    config.sniffer["skip-domain"] = appendUnique(
      config.sniffer["skip-domain"],
      bypassWildcardDomains
    );
  }

  // 3. DNS 放行 Fake-IP（兼容 whitelist 模式），并在无公网 IPv6 环境下关闭 AAAA 解析
  config.dns = config.dns ?? {};
  config.dns.ipv6 = false;
  if (config.dns["fake-ip-filter-mode"] !== "whitelist") {
    config.dns["fake-ip-filter"] = appendUnique(
      config.dns["fake-ip-filter"],
      bypassWildcardDomains
    );
  }

  // 4. 生成并置顶规则（Tailnet 内网保留段始终保持 DIRECT）
  const customRules = [
    ...CUSTOM.directDomains.map((d) => `DOMAIN-SUFFIX,${d},DIRECT`),
    ...cf.processes.map((p) => `PROCESS-NAME,${p},${cfPolicy}`),
    ...cf.domains.map((d) => `DOMAIN-SUFFIX,${d},${cfPolicy}`),
    ...ts.processes.map((p) => `PROCESS-NAME,${p},${tsPolicy}`),
    ...ts.domains.map((d) => `DOMAIN-SUFFIX,${d},${tsPolicy}`),
    ...ts.cidrsV4.map((cidr) => `IP-CIDR,${cidr},DIRECT,no-resolve`),
    ...ts.cidrsV6.map((cidr) => `IP-CIDR6,${cidr},DIRECT,no-resolve`),
  ];
  config.rules = prependUnique(config.rules, customRules);

  return config;
}
```

### 2.3 重置旧连接并重启隧道服务

仅重载 Clash 配置不会断开 `cloudflared.exe` / `tailscaled.exe` 已建立的旧长连接，必须按顺序重置：

1. 保存脚本并在 Clash Verge 中重新加载配置（确认日志无「字段被丢弃」警告）。
2. 在 Clash Verge **连接** 页面点击 **关闭全部连接**。
3. 在管理员 PowerShell 中按实际启用的入口重启对应服务：

```powershell
# 使用 Cloudflare Tunnel 时：
Restart-Service Cloudflared

# 使用 Tailscale Funnel 时：
Restart-Service Tailscale -Force
```

---

## 3. 验收步骤与通过标准

### 3.1 Cloudflare Tunnel 验收

```powershell
# 1) 检查服务状态与 --protocol http2 参数
Get-Service Cloudflared | Select-Object Name, Status, StartType
(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Cloudflared').ImagePath -replace '(--token\s+)\S+','$1***'

# 2) 检查 cloudflared 外联 TCP 7844（RemoteAddress 必须为 198.41.x.x 真实边缘 IP，严禁出现 198.18.x.x）
$cfPid = (Get-Process cloudflared -ErrorAction SilentlyContinue).Id
Get-NetTCPConnection -OwningProcess $cfPid -ErrorAction SilentlyContinue |
  Where-Object State -eq 'Established' |
  Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort | Format-Table -AutoSize

# 3) 运行项目冒烟测试
.\scripts\smoke_test.ps1
```

### 3.2 Tailscale Funnel 验收（启用 Tailscale 时）

```powershell
# 1) 检查 IPv4 默认路由与虚拟 IPv6 路由
Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" |
  Select-Object InterfaceAlias, NextHop, RouteMetric, InterfaceMetric | Format-Table -AutoSize
Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue |
  Where-Object { $_.InterfaceAlias -in @('Meta','Mihomo') -or $_.DestinationPrefix -in @('::/0','::/1') } |
  Select-Object -First 8 InterfaceAlias, DestinationPrefix, NextHop | Format-Table -AutoSize

# 2) 检查 tailscaled 外联 socket（外联 443 的 LocalAddress 应为物理局域网 IP，如 192.168.x.x）
$tsPid = (Get-Process tailscaled -ErrorAction SilentlyContinue).Id
if ($tsPid) {
  Get-NetTCPConnection -OwningProcess $tsPid | Where-Object State -eq 'Established' |
    Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort | Format-Table -AutoSize
}

# 3) 检查 Tailscale 状态与网络探测
tailscale status
tailscale netcheck
```

### 3.3 通过标准总表

| 验收项 | 预期结果 |
| :--- | :--- |
| **Clash 运行时配置** | 服务模式已开启；`find-process-mode: strict`；日志显示验证成功且无字段丢弃警告 |
| **Cloudflare Tunnel** | 存在 4 条连向 `198.41.x.x:7844` 的 `Established` TCP 连接（非 `198.18.x.x` Fake-IP）；Zero Trust 后台显示 `Healthy`；`.\scripts\smoke_test.ps1` 全部通过 |
| **Tailscale（如启用）** | `tailscaled` 外联 443 的 `LocalAddress` 为物理局域网 IP；`tailscale status` 无健康告警；`netcheck` 显示真实宽带公网 IPv4 |
| **MCP 耗时日志** | `data/logs/server/server-*.log` 中正常请求的 `first_body_ms` 稳定在低延迟区间，不再频繁抖动到 `400ms+` |

---

## 4. 边界情况与调优建议

- **本机物理宽带本身有公网 IPv6**：可保持 `ipv6: true` 与 `dns.ipv6: true`（移除脚本中的 `config.dns.ipv6 = false;`），其余 `route-exclude-address`、`sniffer.skip-domain`、`fake-ip-filter` 与置顶规则保持不变。
- **直连 Cloudflare 边缘或海外 DERP 丢包严重**：可将脚本顶部的 `CUSTOM.cloudflaredPolicy` 或 `CUSTOM.tailscalePolicy` 改为订阅中一个低延迟、稳定的**固定单节点名称**（**禁止**指向自动测速或负载均衡组，避免切线导致长连接频繁中断）。
- **彻底绕过 TUN 重启断连**：若在 `tun.route-exclude-address` 中加入了 `198.41.192.0/24` 与 `198.41.200.0/24`，需同时将 `CUSTOM.cloudflaredPolicy` 保持为 `"DIRECT"`（已排除出 TUN 的流量不经过 Mihomo 代理节点）。
- **运营商品级对称 NAT（CGNAT）**：若 `tailscaled` 已绑定物理网卡但 `netcheck` 仍报 `MappingVariesByDestIP: true`，属于 ISP 网络拓扑限制而非 Clash 劫持。
