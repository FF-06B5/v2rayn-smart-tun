"""支持 `python -m smarttun` 与双击独立 `SmartTun.exe` 启动入口。

当用户直接双击打包好的 `SmartTun.exe`（无命令行参数）时，
自动进入 `--foreground` 原生桌面窗口模式（EXE 本身已无黑框），无需打开 PowerShell。
"""

from __future__ import annotations

import ctypes
import multiprocessing
import os
import sys
import traceback
from pathlib import Path


def _ensure_stdio_for_windowed_exe() -> bool:
    """无控制台模式（PyInstaller `--windowed` 或 `pythonw.exe`）下 sys.stdout/stderr 为 None，预先重定向避免 Rich/Uvicorn 崩溃。"""
    was_windowless = sys.stdout is None or sys.stderr is None
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
    return was_windowless


def _report_frozen_crash(exc: BaseException) -> None:
    tb = traceback.format_exc()
    log_path: Path | None = None
    try:
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) / "v2rayn-smart-tun" / "runtime" if appdata else Path.home() / ".v2rayn-smart-tun"
        base.mkdir(parents=True, exist_ok=True)
        log_path = base / "crash.log"
        log_path.write_text(tb, encoding="utf-8")
    except Exception:
        pass
    if sys.platform == "win32":
        detail = f"SmartTun 启动时遇到错误：{exc}"
        if log_path is not None:
            detail += f"\n\n详细日志已保存至：\n{log_path}"
        try:
            ctypes.windll.user32.MessageBoxW(None, detail, "SmartTun", 0x10)
        except Exception:
            pass


def main() -> None:
    multiprocessing.freeze_support()
    is_frozen = bool(getattr(sys, "frozen", False))
    was_windowless = _ensure_stdio_for_windowed_exe()
    if is_frozen and len(sys.argv) == 1:
        sys.argv.extend(["start", "--foreground"])

    try:
        from smarttun.cli import app

        app()
    except (SystemExit, KeyboardInterrupt):
        raise
    except Exception as exc:
        if is_frozen or was_windowless:
            _report_frozen_crash(exc)
        raise


if __name__ == "__main__":
    main()
