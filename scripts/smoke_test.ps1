# ============================================================================
# gemini-win-mcp 冒烟测试（本地 + 公网）
#   .\scripts\smoke_test.ps1            # 本地 127.0.0.1 + 公网 HTTPS 入口（.env 中的 MCP_BASE_URL）都测
#   .\scripts\smoke_test.ps1 -LocalOnly # 只测本地
# ============================================================================
[CmdletBinding()]
param(
    [switch]$LocalOnly,
    [int]$Port = 0
)

$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$script:Pass = 0
$script:Fail = 0

function Check($name, [scriptblock]$test) {
    try {
        $detail = & $test
        Write-Host "  [PASS] $name" -ForegroundColor Green
        if ($detail) { Write-Host "         $detail" -ForegroundColor DarkGray }
        $script:Pass++
    } catch {
        Write-Host "  [FAIL] $name" -ForegroundColor Red
        Write-Host "         $($_.Exception.Message)" -ForegroundColor DarkRed
        $script:Fail++
    }
}

function Read-EnvValue([string]$name) {
    if (-not (Test-Path ".\.env")) { return "" }
    $line = Get-Content ".\.env" -Encoding UTF8 |
        Where-Object { $_ -match "^\s*$name\s*=" } | Select-Object -First 1
    if (-not $line) { return "" }
    return ($line -replace "^\s*$name\s*=\s*", "").Trim()
}

$envPort = Read-EnvValue "MCP_BIND_PORT"
$baseUrl = Read-EnvValue "MCP_BASE_URL"
if ($Port -gt 0) { $listenPort = $Port } elseif ($envPort) { $listenPort = [int]$envPort } else { $listenPort = 54319 }
$localBase = "http://127.0.0.1:$listenPort"

function Invoke-Http([string]$uri, [string]$method = "GET", [hashtable]$headers = @{}, [string]$body = "") {
    $params = @{
        Uri             = $uri
        Method          = $method
        Headers         = $headers
        TimeoutSec      = 20
        UseBasicParsing = $true
    }
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        $params["SkipHttpErrorCheck"] = $true
    }
    if ($body) { $params["Body"] = $body; $params["ContentType"] = "application/json" }
    try {
        return Invoke-WebRequest @params
    } catch [System.Net.WebException] {
        $resp = $_.Exception.Response
        if (-not $resp) { throw }
        $content = ""
        try {
            $stream = $resp.GetResponseStream()
            if ($stream) {
                $reader = New-Object System.IO.StreamReader($stream)
                $content = $reader.ReadToEnd()
                $reader.Dispose()
            }
        } catch { }
        $hdrs = @{}
        foreach ($k in $resp.Headers.AllKeys) {
            $hdrs[$k] = $resp.Headers[$k]
        }
        return [PSCustomObject]@{
            StatusCode = [int]$resp.StatusCode
            Headers    = $hdrs
            Content    = $content
        }
    }
}

function Test-Endpoints([string]$base, [string]$label) {
    Write-Host ""
    Write-Host "=== $label ($base) ===" -ForegroundColor Cyan

    Check "$label · OAuth Authorization Server 元数据返回 200" {
        $r = Invoke-Http "$base/.well-known/oauth-authorization-server"
        if ($r.StatusCode -ne 200) { throw "HTTP $($r.StatusCode)" }
        $j = $r.Content | ConvertFrom-Json
        if (-not $j.registration_endpoint) { throw "缺少 registration_endpoint（DCR 不可用）" }
        if (-not ($j.code_challenge_methods_supported -contains "S256")) { throw "缺少 PKCE S256" }
        if (-not ($j.response_types_supported -contains "code")) { throw "缺少 response_types=code" }
        "issuer=$($j.issuer)"
    }

    Check "$label · OAuth Protected Resource 根路径返回 200" {
        $r = Invoke-Http "$base/.well-known/oauth-protected-resource"
        if ($r.StatusCode -ne 200) { throw "HTTP $($r.StatusCode)（Gemini Discovery 会失败）" }
        $j = $r.Content | ConvertFrom-Json
        if (-not $j.resource) { throw "缺少 resource 字段" }
        "resource=$($j.resource)"
    }

    Check "$label · OAuth Protected Resource 子路径(/mcp/v1)返回 200" {
        $r = Invoke-Http "$base/.well-known/oauth-protected-resource/mcp/v1"
        if ($r.StatusCode -ne 200) { throw "HTTP $($r.StatusCode)" }
        $j = $r.Content | ConvertFrom-Json
        if (-not $j.resource) { throw "缺少 resource 字段" }
        "resource=$($j.resource)"
    }

    Check "$label · /healthz 返回 200" {
        $r = Invoke-Http "$base/healthz"
        if ($r.StatusCode -ne 200) { throw "HTTP $($r.StatusCode)" }
        $j = $r.Content | ConvertFrom-Json
        if (-not $j.ok) { throw "healthz ok=false" }
        "ok=$($j.ok)"
    }

    Check "$label · /icon.png 返回 200 (image/png)" {
        $r = Invoke-Http "$base/icon.png"
        if ($r.StatusCode -ne 200) { throw "HTTP $($r.StatusCode)" }
        $ct = $r.Headers["Content-Type"]
        if ($ct -notmatch "image/png") { throw "Content-Type 异常: $ct" }
        "$ct"
    }

    Check "$label · /favicon.ico 返回 200" {
        $r = Invoke-Http "$base/favicon.ico"
        if ($r.StatusCode -ne 200) { throw "HTTP $($r.StatusCode)" }
        $ct = $r.Headers["Content-Type"]
        if ($ct -notmatch "image/") { throw "Content-Type 异常: $ct" }
        "$ct"
    }

    Check "$label · 未授权 POST /mcp/v1 返回 401 + WWW-Authenticate" {
        $r = Invoke-Http "$base/mcp/v1" "POST" @{
            "Accept"  = "application/json, text/event-stream"
            "Origin"  = $base
        } '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}}'
        if ($r.StatusCode -ne 401) { throw "期望 401，实际 $($r.StatusCode)" }
        $challenge = $r.Headers["WWW-Authenticate"]
        if (-not $challenge) { throw "缺少 WWW-Authenticate 头" }
        if ($challenge -notmatch "resource_metadata=") { throw "WWW-Authenticate 缺少 resource_metadata" }
        $challenge
    }

    Check "$label · 无 token 的 GET /mcp/v1 被拒绝（401/405）" {
        $r = Invoke-Http "$base/mcp/v1" "GET" @{ "Accept" = "text/event-stream" }
        if ($r.StatusCode -notin @(401, 405)) { throw "期望 401/405，实际 $($r.StatusCode)" }
        "HTTP $($r.StatusCode)"
    }

    Check "$label · 错误 Bearer Token 被拒绝" {
        $r = Invoke-Http "$base/mcp/v1" "POST" @{
            "Accept"        = "application/json, text/event-stream"
            "Authorization" = "Bearer invalid-token-for-smoke-test"
        } '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
        if ($r.StatusCode -ne 401) { throw "期望 401，实际 $($r.StatusCode)" }
        "HTTP 401"
    }
}

Write-Host ""
Write-Host "gemini-win-mcp 冒烟测试" -ForegroundColor White
Write-Host "----------------" -ForegroundColor DarkGray

Test-Endpoints $localBase "本地"

if (-not $LocalOnly) {
    if ([string]::IsNullOrWhiteSpace($baseUrl)) {
        Write-Host "  跳过公网测试：.env 中 MCP_BASE_URL 为空" -ForegroundColor Yellow
    } elseif (-not ($baseUrl -like "https://*")) {
        Write-Host "  跳过公网测试：MCP_BASE_URL 不是 https" -ForegroundColor Yellow
    } else {
        Test-Endpoints $baseUrl.TrimEnd("/") "公网"
    }
}

Write-Host ""
if ($script:Fail -eq 0) {
    Write-Host "全部通过：$($script:Pass) 项" -ForegroundColor Green
    exit 0
} else {
    Write-Host "通过 $($script:Pass) 项，失败 $($script:Fail) 项" -ForegroundColor Red
    exit 1
}
