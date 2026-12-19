# ============================================================================
# gemini-win-mcp 系统托盘一键启动脚本（无黑框后台常驻 + WT 实时彩色日志）
#   .\scripts\start_tray.ps1          # 后台静默启动托盘图标
#   .\scripts\start_tray.ps1 -Install # 先同步安装 tray 依赖再启动
# ============================================================================
[CmdletBinding()]
param(
    [switch]$Install
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $OutputEncoding = [System.Text.Encoding]::UTF8
} catch { }

function Fail($msg) {
    Write-Host "  [XX] $msg" -ForegroundColor Red
    exit 1
}

if (-not (Test-Path ".\pyproject.toml")) {
    Fail "当前目录不是 gemini-win-mcp 项目根目录：$Root"
}

if ($Install) {
    if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
        Fail "未找到 uv，请先安装：winget install astral-sh.uv"
    }
    Write-Host "  执行 uv sync --extra dev --extra tray ..." -ForegroundColor Cyan
    & uv sync --extra dev --extra tray
    if ($LASTEXITCODE -ne 0) { Fail "uv sync 失败" }
}

$Python  = Join-Path $Root ".venv\Scripts\python.exe"
$PythonW = Join-Path $Root ".venv\Scripts\pythonw.exe"
if (-not (Test-Path $Python) -or -not (Test-Path $PythonW)) {
    Fail "未找到虚拟环境 .venv，请先运行：.\scripts\start_tray.ps1 -Install"
}

& $Python -c "import pystray, PIL" 2>$null
if ($LASTEXITCODE -ne 0) {
    Fail "尚未安装托盘依赖（pystray / Pillow）。请先运行：.\scripts\start_tray.ps1 -Install"
}

# 检查监听端口是否已被占用（例如已有实例在运行）
$listenPort = 54319
if (Test-Path ".\.env") {
    $portLine = Get-Content ".\.env" -Encoding UTF8 | Where-Object { $_ -match "^\s*MCP_BIND_PORT\s*=" } | Select-Object -First 1
    if ($portLine) {
        $parsed = ($portLine -replace "^\s*MCP_BIND_PORT\s*=\s*", "").Trim()
        if ($parsed -match "^\d+$") { $listenPort = [int]$parsed }
    }
}

$listeners = Get-NetTCPConnection -LocalPort $listenPort -State Listen -ErrorAction SilentlyContinue
if ($listeners) {
    $owners = $listeners | Select-Object -ExpandProperty OwningProcess -Unique
    foreach ($ownerPid in $owners) {
        $proc = Get-Process -Id $ownerPid -ErrorAction SilentlyContinue
        $desc = if ($proc) { "$($proc.ProcessName) (PID $ownerPid)" } else { "PID $ownerPid" }
        Write-Host "  [!!] 端口 $listenPort 已被占用：$desc" -ForegroundColor Yellow
    }
    Fail "请先关闭之前运行的终端服务，再启动托盘版。"
}

$trayEntry = Join-Path $Root "tray.py"
Start-Process -FilePath $PythonW -ArgumentList @("-X", "utf8", $trayEntry) -WorkingDirectory $Root
Write-Host "  [OK] gemini-win-mcp 已在系统托盘后台启动" -ForegroundColor Green
