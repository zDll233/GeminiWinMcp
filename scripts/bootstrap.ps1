# ============================================================================
# gemini-win-mcp 新机幂等一键部署向导（抽象公网 HTTPS 入口 + 独立 GitHub OAuth App）
#   .\scripts\bootstrap.ps1                        # 完整初始化 + 编译启动器 + 启动托盘 + 冒烟测试
#   .\scripts\bootstrap.ps1 -Ingress cloudflare    # 指定 Cloudflare Tunnel 接入检查（主推）
#   .\scripts\bootstrap.ps1 -Ingress tailscale     # 指定 Tailscale Funnel 自动探测与开启（备用）
#   .\scripts\bootstrap.ps1 -Ingress manual        # 手动输入任意公网 HTTPS 反代基址
#   .\scripts\bootstrap.ps1 -NoStart               # 仅初始化与编译，不启动托盘与冒烟测试
#   .\scripts\bootstrap.ps1 -Force                 # 重新交互式生成并覆写已有 .env
#   .\scripts\bootstrap.ps1 -Port 54319            # 指定本地回环监听端口
# ============================================================================
[CmdletBinding()]
param(
    [ValidateSet("auto", "cloudflare", "tailscale", "manual")]
    [string]$Ingress = "auto",
    [switch]$Force,
    [switch]$NoStart,
    [int]$Port = 54319
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $OutputEncoding = [System.Text.Encoding]::UTF8
} catch { }

function Write-Step([string]$title) {
    Write-Host ""
    Write-Host "==> $title" -ForegroundColor Cyan
}

function Write-Ok([string]$msg) {
    Write-Host "  [OK] $msg" -ForegroundColor Green
}

function Write-Warn([string]$msg) {
    Write-Host "  [!!] $msg" -ForegroundColor Yellow
}

function Write-Info([string]$msg) {
    Write-Host "  [..] $msg" -ForegroundColor DarkGray
}

function Fail([string]$msg) {
    Write-Host "  [XX] $msg" -ForegroundColor Red
    exit 1
}

function Read-EnvValue([string]$filePath, [string]$name) {
    if (-not (Test-Path $filePath)) { return "" }
    $line = Get-Content $filePath -Encoding UTF8 |
        Where-Object { $_ -match "^\s*$name\s*=" } |
        Select-Object -First 1
    if (-not $line) { return "" }
    return ($line -replace "^\s*$name\s*=\s*", "").Trim()
}

function Set-EnvLine([string[]]$lines, [string]$name, [string]$value) {
    $replaced = $false
    $result = New-Object System.Collections.Generic.List[string]
    foreach ($line in $lines) {
        if (-not $replaced -and $line -match "^\s*$name\s*=") {
            $result.Add("$name=$value")
            $replaced = $true
        } else {
            $result.Add($line)
        }
    }
    if (-not $replaced) {
        $result.Add("$name=$value")
    }
    return $result.ToArray()
}

function Resolve-CloudflaredExe {
    $cmd = Get-Command cloudflared -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) {
        return $cmd.Source
    }
    $candidates = @()
    if ($env:ProgramFiles) {
        $candidates += (Join-Path $env:ProgramFiles "cloudflared\cloudflared.exe")
    }
    if (${env:ProgramFiles(x86)}) {
        $candidates += (Join-Path ${env:ProgramFiles(x86)} "cloudflared\cloudflared.exe")
    }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }
    return $null
}

function Resolve-TailscaleExe {
    $cmd = Get-Command tailscale -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) {
        return $cmd.Source
    }
    $candidates = @()
    if ($env:ProgramFiles) {
        $candidates += (Join-Path $env:ProgramFiles "Tailscale\tailscale.exe")
    }
    if (${env:ProgramFiles(x86)}) {
        $candidates += (Join-Path ${env:ProgramFiles(x86)} "Tailscale\tailscale.exe")
    }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }
    return $null
}

function Read-RequiredInput([string]$promptText, [string]$defaultValue = "", [switch]$MaskDefault) {
    while ($true) {
        if ($defaultValue) {
            if ($MaskDefault) {
                $masked = if ($defaultValue.Length -ge 4) {
                    "****" + $defaultValue.Substring($defaultValue.Length - 4)
                } else {
                    "****"
                }
                $raw = Read-Host "  $promptText [留空沿用现有密钥 $masked]"
            } else {
                $raw = Read-Host "  $promptText [默认: $defaultValue]"
            }
            if ([string]::IsNullOrWhiteSpace($raw)) { return $defaultValue }
            return $raw.Trim()
        } else {
            $raw = Read-Host "  $promptText"
            if (-not [string]::IsNullOrWhiteSpace($raw)) { return $raw.Trim() }
            Write-Warn "该项不能为空，请重新输入。"
        }
    }
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  gemini-win-mcp 新机一键初始化向导" -ForegroundColor White
Write-Host "============================================================" -ForegroundColor Cyan

# ----------------------------------------------------------------------------
# 1. 环境预检
# ----------------------------------------------------------------------------
Write-Step "1/7 环境预检"

if (-not (Test-Path ".\pyproject.toml")) {
    Fail "当前目录不是 gemini-win-mcp 项目根目录：$Root"
}
$envFile = Join-Path $Root ".env"
if ((Test-Path $envFile) -and (-not $PSBoundParameters.ContainsKey("Port"))) {
    $existingPortRaw = Read-EnvValue $envFile "MCP_BIND_PORT"
    if ($existingPortRaw -match "^\d+$") {
        $Port = [int]$existingPortRaw
    }
}

if ($Port -lt 1 -or $Port -gt 65535) {
    Fail "无效端口：$Port（合法范围 1-65535）"
}
Write-Ok "项目根目录：$Root"

$missing = @()
if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Write-Warn "未找到 uv，请先安装：winget install astral-sh.uv"
    $missing += "uv"
} else {
    Write-Ok "已检测到 uv：$((Get-Command uv).Source)"
}

$cloudflaredExe = Resolve-CloudflaredExe
if ($cloudflaredExe) {
    Write-Ok "已检测到 cloudflared：$cloudflaredExe"
} else {
    Write-Info "未检测到 cloudflared（如使用 Cloudflare Tunnel，参考 docs/networking/cloudflare-tunnel.md）"
}

$tailscaleExe = Resolve-TailscaleExe
if ($tailscaleExe) {
    Write-Ok "已检测到 tailscale：$tailscaleExe"
} else {
    Write-Info "未检测到 tailscale（如使用 Tailscale Funnel 备用方案，参考 docs/networking/tailscale-funnel.md）"
}

if ($missing.Count -gt 0) {
    Fail "缺少必要依赖（$($missing -join ', ')），请安装完成后重新运行本脚本。"
}

# ----------------------------------------------------------------------------
# 2. 同步依赖（重建/同步本机 .venv）
# ----------------------------------------------------------------------------
Write-Step "2/7 同步 Python 虚拟环境（uv sync --extra dev --extra tray）"
& uv sync --extra dev --extra tray
if ($LASTEXITCODE -ne 0) {
    Fail "uv sync 执行失败（exit=$LASTEXITCODE）"
}
Write-Ok "虚拟环境 .venv 已就绪"

# ----------------------------------------------------------------------------
# 3. 脏迁移状态检测
# ----------------------------------------------------------------------------
Write-Step "3/7 检测 OAuth 持久化状态完整性"

$oauthProxyDir = Join-Path $Root "data\fastmcp\oauth-proxy"
$fastmcpDir = Join-Path $Root "data\fastmcp"
$jwtKeyFile = Join-Path $Root "data\jwt_signing.key"

if (Test-Path $oauthProxyDir) {
    $infoFiles = Get-ChildItem -Path $oauthProxyDir -Filter "*-info.json" -File -ErrorAction SilentlyContinue
    $normRoot = [System.IO.Path]::GetFullPath($Root).TrimEnd('\').ToLowerInvariant()
    $mismatched = @()

    foreach ($infoFile in $infoFiles) {
        try {
            $parsed = Get-Content -Path $infoFile.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($parsed -and $parsed.directory) {
                $recordedDir = [System.IO.Path]::GetFullPath([string]$parsed.directory).TrimEnd('\').ToLowerInvariant()
                $isUnderRoot = ($recordedDir -eq $normRoot) -or $recordedDir.StartsWith($normRoot + "\")
                if (-not $isUnderRoot) {
                    $mismatched += [PSCustomObject]@{
                        File      = $infoFile.Name
                        Directory = [string]$parsed.directory
                    }
                }
            }
        } catch {
            Write-Info "跳过无法解析的状态文件：$($infoFile.Name)"
        }
    }

    if ($mismatched.Count -gt 0) {
        Write-Host ""
        Write-Host "  [!!] 警告：检测到 data/fastmcp/oauth-proxy 中的状态目录与当前项目路径不一致！" -ForegroundColor Yellow
        Write-Host "       疑似直接从旧机器拷贝了 data/ 目录，这会导致 OAuth 状态解密或读写异常。" -ForegroundColor Yellow
        foreach ($item in $mismatched) {
            Write-Host "       - $($item.File): $($item.Directory)" -ForegroundColor DarkYellow
        }
        Write-Host "       当前项目根目录：$Root" -ForegroundColor DarkYellow
        $cleanAns = Read-Host "  是否清理 data/fastmcp 与 data/jwt_signing.key 以重新初始化？[y/N]"
        if ($cleanAns -match "^(y|yes)$") {
            if (Test-Path $fastmcpDir) {
                Remove-Item -Path $fastmcpDir -Recurse -Force
                Write-Ok "已清理 $fastmcpDir"
            }
            if (Test-Path $jwtKeyFile) {
                Remove-Item -Path $jwtKeyFile -Force
                Write-Ok "已清理 $jwtKeyFile"
            }
        } else {
            Write-Warn "已保留现有 data/ 状态；若后续启动报 OAuth 解密错误，请手动清理后重试。"
        }
    } else {
        Write-Ok "OAuth 状态目录检查正常"
    }
} else {
    Write-Ok "全新环境，无需清理旧 OAuth 状态"
}

# ----------------------------------------------------------------------------
# 4. 公网 HTTPS 入口检查（Cloudflare Tunnel / Tailscale Funnel / 手动）
# ----------------------------------------------------------------------------
Write-Step "4/7 公网 HTTPS 入口检查"

$existingBaseUrl = Read-EnvValue $envFile "MCP_BASE_URL"
$existingServerName = Read-EnvValue $envFile "MCP_SERVER_NAME"
$selectedIngress = $Ingress

if ($selectedIngress -eq "auto") {
    $cfSvc = Get-Service -Name Cloudflared -ErrorAction SilentlyContinue
    if ($cfSvc -or $cloudflaredExe) {
        $defaultChoice = "1"
    } elseif ($tailscaleExe) {
        $defaultChoice = "2"
    } else {
        $defaultChoice = "3"
    }
    Write-Host "  请选择本机公网 HTTPS 接入方式：" -ForegroundColor White
    Write-Host "    [1] Cloudflare Tunnel（推荐主方案，docs/networking/cloudflare-tunnel.md）" -ForegroundColor Gray
    Write-Host "    [2] Tailscale Funnel（免域名备用方案，docs/networking/tailscale-funnel.md）" -ForegroundColor Gray
    Write-Host "    [3] 手动填写其他公网 HTTPS 反向代理基址" -ForegroundColor Gray
    $pick = Read-Host "  请输入选项 [默认: $defaultChoice]"
    if ([string]::IsNullOrWhiteSpace($pick)) { $pick = $defaultChoice }
    switch ($pick.Trim()) {
        "1" { $selectedIngress = "cloudflare" }
        "2" { $selectedIngress = "tailscale" }
        default { $selectedIngress = "manual" }
    }
}

$baseUrl = ""
$hostLabel = ($env:COMPUTERNAME).Trim().ToLowerInvariant()
$hostLabel = ($hostLabel -replace "[^a-z0-9\-_]", "-")
if (-not $hostLabel) { $hostLabel = "win" }
$defaultServerName = if ($existingServerName) { $existingServerName } else { "gemini-win-mcp-$hostLabel" }

if ($selectedIngress -eq "cloudflare") {
    $cfSvc = Get-Service -Name Cloudflared -ErrorAction SilentlyContinue
    if ($cfSvc) {
        if ($cfSvc.Status -eq "Running") {
            Write-Ok "Cloudflared Windows 服务正在运行"
        } else {
            Write-Warn "Cloudflared 服务当前状态为 $($cfSvc.Status)，请确认已启动（docs/networking/cloudflare-tunnel.md）。"
        }
        $imgPath = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Cloudflared" -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
        if ($imgPath -and ($imgPath -notmatch "--protocol\s+http2")) {
            Write-Warn "检测到 Cloudflared 服务未启用 --protocol http2，建议按 docs/networking/cloudflare-tunnel.md 强制切换为 http2。"
        }
    } else {
        Write-Warn "未检测到 Cloudflared Windows 服务，请先按 docs/networking/cloudflare-tunnel.md 完成隧道注册。"
    }

    while ($true) {
        $baseUrl = (Read-RequiredInput "公网 HTTPS 根地址（MCP_BASE_URL，如 https://my-host.example.com）" $existingBaseUrl).TrimEnd('/')
        if ($baseUrl -like "https://*") { break }
        Write-Warn "MCP_BASE_URL 必须以 https:// 开头，请重新输入。"
    }
    Write-Ok "公网根地址（Cloudflare Tunnel）：$baseUrl"
    Write-Info "默认 MCP_SERVER_NAME：$defaultServerName"
} elseif ($selectedIngress -eq "tailscale") {
    if (-not $tailscaleExe) {
        Fail "已选择 Tailscale Funnel 模式，但未检测到 tailscale，请先安装：winget install Tailscale.Tailscale"
    }

    $tsJsonRaw = & $tailscaleExe status --json 2>&1
    if ($LASTEXITCODE -ne 0) {
        Fail "无法获取 Tailscale 状态（请确认已启动并登录 Tailscale）：$tsJsonRaw"
    }

    try {
        $tsStatus = ($tsJsonRaw | Out-String) | ConvertFrom-Json
    } catch {
        Fail "解析 tailscale status --json 输出失败：$($_.Exception.Message)"
    }

    $dnsName = ""
    if ($tsStatus.Self -and $tsStatus.Self.DNSName) {
        $dnsName = ([string]$tsStatus.Self.DNSName).Trim().TrimEnd('.')
    }
    if (-not $dnsName) {
        Fail "未能从 tailscale status --json 解析到 Self.DNSName，请先在 Tailscale 管理台启用 MagicDNS 并登录本机。"
    }

    $baseUrl = "https://$dnsName"
    if ($tsStatus.Self -and $tsStatus.Self.HostName) {
        $hostLabel = ([string]$tsStatus.Self.HostName).Trim().ToLowerInvariant()
    } else {
        $hostLabel = $dnsName.Split('.')[0].ToLowerInvariant()
    }
    $hostLabel = ($hostLabel -replace "[^a-z0-9\-_]", "-")
    if (-not $existingServerName) {
        $defaultServerName = "gemini-win-mcp-$hostLabel"
    }

    Write-Ok "探测到 Tailscale DNSName：$dnsName"
    Write-Ok "公网根地址（Tailscale Funnel）：$baseUrl"
    Write-Info "默认 MCP_SERVER_NAME：$defaultServerName"

    $funnelStatusRaw = (& $tailscaleExe funnel status 2>&1 | Out-String)
    $portPattern = "(127\.0\.0\.1|localhost):$Port\b|:$Port\b"
    $funnelMapped = ($LASTEXITCODE -eq 0) -and ($funnelStatusRaw -match $portPattern)

    if ($funnelMapped) {
        Write-Ok "Tailscale Funnel 已映射端口 $Port"
    } else {
        Write-Warn "尚未检测到端口 $Port 的 Tailscale Funnel 映射。"
        $enableAns = Read-Host "  是否立即执行 'tailscale funnel --bg $Port' 开启公网映射？[Y/n]"
        if ([string]::IsNullOrWhiteSpace($enableAns) -or $enableAns -match "^(y|yes)$") {
            & $tailscaleExe funnel --bg $Port
            if ($LASTEXITCODE -ne 0) {
                Write-Warn "tailscale funnel --bg $Port 返回非零退出码（$LASTEXITCODE），请确认 Tailnet ACL 已开启 Funnel 权限。"
            } else {
                Write-Ok "已开启 Tailscale Funnel（$baseUrl -> 127.0.0.1:$Port）"
            }
        } else {
            Write-Warn "已跳过开启 Funnel，请稍后手动执行：tailscale funnel --bg $Port"
        }
    }
} else {
    while ($true) {
        $baseUrl = (Read-RequiredInput "公网 HTTPS 根地址（MCP_BASE_URL，如 https://my-host.example.com）" $existingBaseUrl).TrimEnd('/')
        if ($baseUrl -like "https://*") { break }
        Write-Warn "MCP_BASE_URL 必须以 https:// 开头，请重新输入。"
    }
    Write-Ok "公网根地址（手动反代）：$baseUrl"
    Write-Info "默认 MCP_SERVER_NAME：$defaultServerName"
}

$proxyCandidates = @("clash-verge", "mihomo", "clash", "clash-meta", "sing-box")
$runningProxies = Get-Process -ErrorAction SilentlyContinue |
    Where-Object { $proxyCandidates -contains $_.ProcessName.ToLowerInvariant() } |
    Select-Object -ExpandProperty ProcessName -Unique
if ($runningProxies) {
    Write-Warn "检测到代理/TUN 进程（$($runningProxies -join ', ')）：请确认已按 docs/networking/clash-verge-coexistence.md 配置隧道进程与域名的直连及 Fake-IP 放行。"
}

# ----------------------------------------------------------------------------
# 5. 交互式生成 .env
# ----------------------------------------------------------------------------
Write-Step "5/7 配置 .env"

$envFile = Join-Path $Root ".env"
$envExample = Join-Path $Root ".env.example"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if ((Test-Path $envFile) -and (-not $Force)) {
    Write-Ok "检测到已有 .env，默认保留现有密钥配置（如需重新向导覆写，请传入 -Force）"
} else {
    if (-not (Test-Path $envExample)) {
        Fail "缺少模板文件：$envExample"
    }

    $existingLogin = Read-EnvValue $envFile "ALLOWED_GITHUB_LOGINS"
    $existingClientId = Read-EnvValue $envFile "GITHUB_CLIENT_ID"
    $existingClientSecret = Read-EnvValue $envFile "GITHUB_CLIENT_SECRET"

    Write-Host ""
    Write-Host "  ┌──────────────────────────────────────────────────────────────┐" -ForegroundColor Magenta
    Write-Host "  │  请在 GitHub 创建本机专属 OAuth App：                        │" -ForegroundColor Magenta
    Write-Host "  │  https://github.com/settings/developers -> New OAuth App     │" -ForegroundColor Magenta
    Write-Host "  └──────────────────────────────────────────────────────────────┘" -ForegroundColor Magenta
    Write-Host "    Application name           : $defaultServerName" -ForegroundColor White
    Write-Host "    Homepage URL               : $baseUrl" -ForegroundColor Green
    Write-Host "    Authorization callback URL : $baseUrl/auth/callback" -ForegroundColor Green
    Write-Host ""

    $allowedLogins = Read-RequiredInput "允许登录的 GitHub 用户名（ALLOWED_GITHUB_LOGINS，多个逗号分隔）" $existingLogin
    $clientId = Read-RequiredInput "GitHub OAuth App Client ID（GITHUB_CLIENT_ID）" $existingClientId
    $clientSecret = Read-RequiredInput "GitHub OAuth App Client Secret（GITHUB_CLIENT_SECRET）" $existingClientSecret -MaskDefault

    $lines = Get-Content -Path $envExample -Encoding UTF8
    $lines = Set-EnvLine $lines "MCP_BASE_URL" $baseUrl
    $lines = Set-EnvLine $lines "MCP_BIND_PORT" "$Port"
    $lines = Set-EnvLine $lines "MCP_SERVER_NAME" $defaultServerName
    $lines = Set-EnvLine $lines "ALLOWED_GITHUB_LOGINS" $allowedLogins
    $lines = Set-EnvLine $lines "GITHUB_CLIENT_ID" $clientId
    $lines = Set-EnvLine $lines "GITHUB_CLIENT_SECRET" $clientSecret

    [System.IO.File]::WriteAllText($envFile, ($lines -join "`r`n") + "`r`n", $utf8NoBom)
    Write-Ok "已生成 $envFile"
}

# ----------------------------------------------------------------------------
# 6. 生成 config/policy.local.yaml
# ----------------------------------------------------------------------------
Write-Step "6/7 检查本机策略覆盖 config/policy.local.yaml"

$localPolicyFile = Join-Path $Root "config\policy.local.yaml"
if (Test-Path $localPolicyFile) {
    Write-Ok "已存在 $localPolicyFile，保留本机自定义策略"
} else {
    $parentDir = Split-Path -Parent $Root
    $escapedParent = $parentDir.Replace("'", "''")
    $policyContent = @(
        "# 本机专属策略覆盖（不入 Git，由 scripts/bootstrap.ps1 自动生成）",
        "# 更多可覆盖项请参考 config/policy.local.yaml.example",
        "workspace_roots:",
        "  - alias: dev",
        "    path: '$escapedParent'"
    ) -join "`r`n"
    [System.IO.File]::WriteAllText($localPolicyFile, $policyContent + "`r`n", $utf8NoBom)
    Write-Ok "已生成 $localPolicyFile（dev -> $parentDir）"
}

# ----------------------------------------------------------------------------
# 7. 编译启动器并验收
# ----------------------------------------------------------------------------
Write-Step "7/7 编译 GeminiWinMcp.exe 并验收"

$buildScript = Join-Path $Root "scripts\build_launcher.ps1"
& $buildScript
if ($LASTEXITCODE -ne 0) {
    Fail "编译启动器失败（exit=$LASTEXITCODE）"
}

if (-not $NoStart) {
    $envPortRaw = Read-EnvValue $envFile "MCP_BIND_PORT"
    $listenPort = if ($envPortRaw -match "^\d+$") { [int]$envPortRaw } else { $Port }
    $listeners = Get-NetTCPConnection -LocalPort $listenPort -State Listen -ErrorAction SilentlyContinue

    if ($listeners) {
        Write-Ok "端口 $listenPort 已在监听，跳过重复启动托盘"
    } else {
        $startTrayScript = Join-Path $Root "scripts\start_tray.ps1"
        & $startTrayScript
        if ($LASTEXITCODE -ne 0) {
            Fail "启动托盘服务失败（exit=$LASTEXITCODE）"
        }

        Write-Info "等待 http://127.0.0.1:$listenPort/healthz 就绪..."
        $ready = $false
        for ($i = 0; $i -lt 30; $i++) {
            Start-Sleep -Milliseconds 500
            try {
                $resp = Invoke-WebRequest -Uri "http://127.0.0.1:$listenPort/healthz" -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop
                if ($resp.StatusCode -eq 200) {
                    $ready = $true
                    break
                }
            } catch { }
        }
        if ($ready) {
            Write-Ok "本地服务 /healthz 已就绪"
        } else {
            Write-Warn "等待 /healthz 超时，请查看 data/logs/ 排查启动日志。"
        }
    }

    $smokeScript = Join-Path $Root "scripts\smoke_test.ps1"
    & $smokeScript -Port $listenPort
    if ($LASTEXITCODE -ne 0) {
        Write-Warn "冒烟测试存在未通过项（exit=$LASTEXITCODE），请根据上方输出排查。"
    }
} else {
    Write-Info "已指定 -NoStart，跳过托盘启动与冒烟测试。"
}

$finalBaseUrl = Read-EnvValue $envFile "MCP_BASE_URL"
if ([string]::IsNullOrWhiteSpace($finalBaseUrl)) {
    $finalBaseUrl = $baseUrl
}
$finalBaseUrl = $finalBaseUrl.TrimEnd('/')
$finalMcpPath = Read-EnvValue $envFile "MCP_PATH"
if ([string]::IsNullOrWhiteSpace($finalMcpPath)) {
    $finalMcpPath = "/mcp/v1"
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Green
Write-Host "  初始化完成！请将以下地址填入 Gemini Custom App：" -ForegroundColor Green
Write-Host "  $finalBaseUrl$finalMcpPath" -ForegroundColor White
Write-Host "============================================================" -ForegroundColor Green
Write-Host ""
