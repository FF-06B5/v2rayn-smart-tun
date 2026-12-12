<#
.SYNOPSIS
    一键打包 SmartTun 为可发布的 Windows 目录版可执行程序（供 GitHub Releases 分发）。
.NOTES
    需要先执行: uv sync --extra dev
    再执行: uv pip install pyinstaller
#>
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root
try {
    Write-Host "[SmartTun] 正在生成高清应用图标 (.ico)..." -ForegroundColor Cyan
    $IcoPath = uv run python -c "from pathlib import Path; from smarttun.icons import ensure_app_ico; print(ensure_app_ico(Path('.runtime')))"

    Write-Host "[SmartTun] 正在打包可执行程序..." -ForegroundColor Cyan
    uv run pyinstaller `
        --name "SmartTun" `
        --noconfirm `
        --clean `
        --windowed `
        --icon "$IcoPath" `
        --add-data "src\smarttun\web\static;smarttun\web\static" `
        --hidden-import "uvicorn.logging" `
        --hidden-import "uvicorn.loops.auto" `
        --hidden-import "uvicorn.protocols.http.auto" `
        --hidden-import "uvicorn.protocols.websockets.auto" `
        --hidden-import "pystray._win32" `
        --hidden-import "webview.platforms.winforms" `
        src\smarttun\__main__.py

    Write-Host "[SmartTun] 打包完成：dist\SmartTun\SmartTun.exe" -ForegroundColor Green
    Write-Host "提示：首次使用请以管理员运行 SmartTun.exe setup-driver 获取官方 WinDivert 驱动。" -ForegroundColor Yellow
} finally {
    Pop-Location
}
