# ============================================================================
# 编译根目录双击启动器 GeminiWinMcp.exe（调用系统自带 .NET Framework csc.exe）
#   .\scripts\build_launcher.ps1
# ============================================================================
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$Python = Join-Path $Root ".venv\Scripts\python.exe"
$IconPng = Join-Path $Root "assets\icon.png"
$IconIco = Join-Path $Root "assets\icon.ico"
$SourceCs = Join-Path $Root "scripts\launcher.cs"
$OutExe = Join-Path $Root "GeminiWinMcp.exe"

if (-not (Test-Path $SourceCs)) {
    throw "未找到源码：$SourceCs"
}

# 1. 从 assets/icon.png 生成多分辨率 assets/icon.ico
if (Test-Path $IconPng) {
    if (-not (Test-Path $Python)) {
        throw "未找到虚拟环境 Python：$Python"
    }
    & $Python -c "from PIL import Image; img = Image.open(r'$IconPng').convert('RGBA'); img.save(r'$IconIco', format='ICO', sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])"
    if ($LASTEXITCODE -ne 0) {
        throw "生成 icon.ico 失败（请确认已安装 Pillow：uv sync --extra tray）"
    }
}

# 2. 查找系统自带 csc.exe
$CscCandidates = @(
    "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
    "$env:SystemRoot\Microsoft.NET\Framework\v4.0.30319\csc.exe"
)
$Csc = $CscCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $Csc) {
    throw "未找到 .NET Framework csc.exe"
}

$cscArgs = @(
    "/nologo",
    "/utf8output",
    "/target:winexe",
    "/optimize+",
    "/platform:anycpu",
    "/r:System.Windows.Forms.dll",
    "/out:$OutExe"
)
if (Test-Path $IconIco) {
    $cscArgs += "/win32icon:$IconIco"
}
$cscArgs += $SourceCs

& $Csc @cscArgs
if ($LASTEXITCODE -ne 0) {
    throw "csc.exe 编译失败（exit=$LASTEXITCODE）"
}

$sizeKb = [math]::Round((Get-Item $OutExe).Length / 1KB, 1)
Write-Host "  [OK] 已生成 $OutExe ($sizeKb KB)" -ForegroundColor Green
