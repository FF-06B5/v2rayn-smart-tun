<#
.SYNOPSIS
    一键打包 SmartTun 为可双击运行的独立 Windows 可执行程序（dist\SmartTun.exe），供 GitHub Releases 分发。
.PARAMETER Mode
    打包模式：onefile（默认，生成单个 SmartTun.exe，最适合普通用户下载双击）或 onedir（便携目录版）。
.NOTES
    无需修改项目依赖：脚本通过 `uv run --with pyinstaller` 自动隔离加载 PyInstaller。
#>
param(
    [ValidateSet("onefile", "onedir")]
    [string]$Mode = "onefile"
)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root
try {
    Write-Host "[SmartTun] 正在生成高清应用图标 (.ico)..." -ForegroundColor Cyan
    $IcoPath = (uv run python -c "from pathlib import Path; from smarttun.icons import ensure_app_ico; print(ensure_app_ico(Path('.runtime')))").Trim()
    if (-not (Test-Path $IcoPath)) {
        throw "未能生成应用图标：$IcoPath"
    }

    $IcoPath = (Resolve-Path $IcoPath).Path
    $StaticDir = Join-Path $Root "src\smarttun\web\static"
    $EntryScript = Join-Path $Root "src\smarttun\__main__.py"

    $ModeFlag = if ($Mode -eq "onefile") { "--onefile" } else { "--onedir" }
    Write-Host "[SmartTun] 正在以 $Mode 模式打包 SmartTun.exe..." -ForegroundColor Cyan

    uv run --with pyinstaller pyinstaller `
        --name "SmartTun" `
        --noconfirm `
        --clean `
        --windowed `
        $ModeFlag `
        --specpath "build" `
        --icon "$IcoPath" `
        --add-data "${StaticDir};smarttun\web\static" `
        --collect-all "webview" `
        --collect-all "pythonnet" `
        --collect-all "clr_loader" `
        --collect-all "cffi" `
        --hidden-import "_cffi_backend" `
        --hidden-import "cffi" `
        --hidden-import "uvicorn.logging" `
        --hidden-import "uvicorn.loops.auto" `
        --hidden-import "uvicorn.protocols.http.auto" `
        --hidden-import "uvicorn.protocols.http.h11_impl" `
        --hidden-import "uvicorn.protocols.websockets.auto" `
        --hidden-import "uvicorn.protocols.websockets.websockets_impl" `
        --hidden-import "uvicorn.lifespan.on" `
        --hidden-import "pystray._win32" `
        --hidden-import "webview.platforms.winforms" `
        --hidden-import "webview.platforms.edgechromium" `
        --hidden-import "maxminddb" `
        --hidden-import "maxminddb.extension" `
        "$EntryScript"

    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller 打包失败（退出码 $LASTEXITCODE）"
    }

    $ExePath = if ($Mode -eq "onefile") {
        Join-Path $Root "dist\SmartTun.exe"
    } else {
        Join-Path $Root "dist\SmartTun\SmartTun.exe"
    }

    if (-not (Test-Path $ExePath)) {
        throw "未找到打包产物：$ExePath"
    }

    $Hash = (Get-FileHash -Path $ExePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $ShaFile = "$ExePath.sha256"
    "$Hash  SmartTun.exe" | Set-Content -Path $ShaFile -Encoding ascii
    $SizeMB = [math]::Round((Get-Item $ExePath).Length / 1MB, 2)

    Write-Host "[SmartTun] 打包成功：$ExePath ($SizeMB MB)" -ForegroundColor Green
    Write-Host "[SmartTun] SHA-256：$Hash" -ForegroundColor Green
    Write-Host "提示：用户下载 SmartTun.exe 后直接双击打开，首次在面板点击“一键下载驱动”和“以管理员重启”即可使用。" -ForegroundColor Yellow
} finally {
    Pop-Location
}
