"""桌面单窗口置顶唤醒器 & v2rayN 无感伴生服务（Windows 计划任务）管理。

能力：
1. `open_dashboard_window(url)`：
   - 先用 Win32 `EnumWindows` 查找已打开的 `SmartTun` 独立窗口；如果已存在，直接恢复并置顶激活，
     **绝不再因为点两下托盘而弹出两个窗口**！
   - 若尚未打开，再以 Edge/Chrome `--app=` 无地址栏独立窗模式启动，并带防抖保护。
2. `install_companion_task` / `uninstall_companion_task`：
   - 注册一个免 UAC 弹窗的 Windows 登录计划任务（`SmartTunCompanion`，`/RL HIGHEST`），
     静默后台待机（0 拦截、不弹窗）；只要打开原版 `v2rayN.exe`，1~2 秒内自动唤醒单进程接管，
     关闭 `v2rayN.exe` 后自动静默休眠。
"""

from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path
from xml.sax.saxutils import escape as _xml_escape

from smarttun.config import default_runtime_dir
from smarttun.v2rayn.detector import detect_v2rayn

COMPANION_TASK_NAME = "SmartTunCompanion"
DASHBOARD_TITLE_MARKER = "SmartTun"

_CHROMIUM_CANDIDATES: tuple[str, ...] = (
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
)

_WINDOW_LOCK = threading.Lock()
_LAST_OPEN_TS: float = 0.0
_TASK_CACHE_LOCK = threading.Lock()
_TASK_INSTALLED_CACHE: tuple[bool, float] | None = None
_CREATE_NO_WINDOW = 0x08000000


def _hidden_subprocess_run(cmd: list[str], *, timeout: float = 8.0) -> subprocess.CompletedProcess[str]:
    """在无控制台 GUI 进程（SmartTun.exe / pythonw.exe）中完全静默执行子命令，绝不闪烁黑框抢焦点。"""
    kwargs: dict[str, object] = {
        "capture_output": True,
        "text": True,
        "errors": "replace",
        "timeout": timeout,
        "check": False,
    }
    if sys.platform == "win32":
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0  # SW_HIDE
        kwargs["encoding"] = "mbcs"
        kwargs["startupinfo"] = si
        kwargs["creationflags"] = _CREATE_NO_WINDOW
    return subprocess.run(cmd, **kwargs)  # type: ignore[arg-type, return-value]


def is_fullscreen_app_active() -> bool:
    """通过 Win32 `SHQueryUserNotificationState` 检测当前是否处于全屏游戏 / 独占全屏应用 / 演示模式。"""
    if sys.platform != "win32":
        return False
    try:
        state = ctypes.c_int(0)
        hr = ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(state))
        if hr != 0:
            return False
        # QUNS_BUSY(2) | QUNS_RUNNING_D3D_FULL_SCREEN(3) | QUNS_PRESENTATION_MODE(4)
        return state.value in (2, 3, 4)
    except Exception:
        return False


def _find_chromium_browser() -> str | None:
    for candidate in _CHROMIUM_CANDIDATES:
        if Path(candidate).exists():
            return candidate
    for exe in ("msedge.exe", "chrome.exe"):
        found = shutil.which(exe)
        if found:
            return found
    return None


def focus_existing_dashboard_window(title_marker: str = DASHBOARD_TITLE_MARKER) -> bool:
    """在 Windows 上查找已打开的 SmartTun 窗口并将其置顶还原；找到返回 True。"""
    if sys.platform != "win32":
        return False
    try:
        user32 = ctypes.windll.user32
        matched_hwnd: list[int] = []

        @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
        def _enum_cb(hwnd: int, _lparam: int) -> bool:
            if not user32.IsWindowVisible(hwnd):
                return True
            length = user32.GetWindowTextLengthW(hwnd)
            if length <= 0:
                return True
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            title = buf.value
            if title_marker in title and ("智能" in title or "v2rayn-smart-tun" in title.lower()):
                matched_hwnd.append(hwnd)
                return False
            return True

        user32.EnumWindows(_enum_cb, 0)
        if not matched_hwnd:
            return False

        hwnd = matched_hwnd[0]
        sw_restore = 9
        user32.ShowWindow(hwnd, sw_restore)
        try:
            user32.AllowSetForegroundWindow(-1)
        except Exception:
            pass
        user32.BringWindowToTop(hwnd)
        user32.SetForegroundWindow(hwnd)
        return True
    except Exception:
        return False


def open_dashboard_window(url: str) -> None:
    """严格单窗口打开 SmartTun 独立面板：已打开则置顶唤醒，否则新建一个独立 App 窗。"""
    global _LAST_OPEN_TS
    with _WINDOW_LOCK:
        # 1. 若已有窗口直接激活置顶，绝不多开第二个界面
        if focus_existing_dashboard_window():
            return

        # 2. 防双击抖动：1.5 秒内刚拉起过新进程则不再重复 spawn
        now = time.monotonic()
        if (now - _LAST_OPEN_TS) < 1.5:
            return
        _LAST_OPEN_TS = now

        browser = _find_chromium_browser()
        if browser:
            try:
                subprocess.Popen(
                    [browser, f"--app={url}", "--window-size=1080,740"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                return
            except OSError:
                pass
        webbrowser.open(url)


def _find_pythonw_or_python() -> Path:
    exe = Path(sys.executable)
    if exe.name.lower() == "python.exe":
        pyw = exe.with_name("pythonw.exe")
        if pyw.exists():
            return pyw
    return exe


def launch_detached_desktop(project_root: Path, cli_args: list[str]) -> bool:
    """脱离当前终端进程组启动 SmartTun（兼容开发态 pythonw.exe 与打包后的 SmartTun.exe）。"""
    if sys.platform != "win32":
        return False
    detached_process = 0x00000008
    create_new_process_group = 0x00000200
    create_no_window = 0x08000000
    if getattr(sys, "frozen", False):
        cmd = [str(Path(sys.executable)), *cli_args]
        cwd = str(Path(sys.executable).parent)
    else:
        py_exe = _find_pythonw_or_python()
        cmd = [str(py_exe), "-m", "smarttun", *cli_args]
        cwd = str(project_root)
    try:
        subprocess.Popen(
            cmd,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            creationflags=detached_process | create_new_process_group | create_no_window,
        )
        return True
    except OSError:
        return False


def relaunch_current_app(project_root: Path, *, companion: bool = False) -> bool:
    """平滑重启当前 SmartTun 实例（若当前已是管理员权限，子进程会自动继承管理员权限且免 UAC 弹窗）。"""
    args = ["start", "--foreground", "--replace"]
    if companion:
        args.append("--companion")
    return launch_detached_desktop(project_root, args)


def run_companion_task_now() -> bool:
    """立即触发一次已注册的 Windows 伴生计划任务，让伴生模式在当前会话无需重启即刻生效。"""
    if sys.platform != "win32":
        return False
    try:
        res = _hidden_subprocess_run(["schtasks", "/Run", "/TN", COMPANION_TASK_NAME], timeout=8)
        return res.returncode == 0
    except Exception:
        return False


def _invalidate_companion_task_cache() -> None:
    global _TASK_INSTALLED_CACHE
    with _TASK_CACHE_LOCK:
        _TASK_INSTALLED_CACHE = None


def _check_companion_task_via_registry() -> bool | None:
    """零子进程快速检测计划任务（优先 System32\\Tasks XML，再查注册表），绝不创建任何命令行进程。"""
    if sys.platform != "win32":
        return False
    # 1. Windows 计划任务 XML 位于 %SystemRoot%\System32\Tasks\<TaskName>，普通用户与管理员均可直接判存
    try:
        sys_root = os.environ.get("SystemRoot", r"C:\Windows")
        tasks_dir = Path(sys_root) / "System32" / "Tasks"
        if tasks_dir.is_dir():
            return (tasks_dir / COMPANION_TASK_NAME).exists()
    except OSError:
        pass
    # 2. 备选：管理员权限下可直接查注册表 TaskCache\Tree
    try:
        import winreg

        tree_path = rf"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\{COMPANION_TASK_NAME}"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, tree_path):
                return True
        except FileNotFoundError:
            return False
    except OSError:
        return None


def is_companion_task_installed(*, use_cache: bool = True) -> bool:
    """检测 Windows 计划任务 `SmartTunCompanion` 是否已安装（纯注册表零子进程 + 静默回退 + 缓存）。"""
    global _TASK_INSTALLED_CACHE
    if sys.platform != "win32":
        return False

    now = time.monotonic()
    if use_cache:
        with _TASK_CACHE_LOCK:
            if _TASK_INSTALLED_CACHE is not None and (now - _TASK_INSTALLED_CACHE[1]) < 60.0:
                return _TASK_INSTALLED_CACHE[0]

    reg_hit = _check_companion_task_via_registry()
    if reg_hit is not None:
        result = reg_hit
    else:
        try:
            res = _hidden_subprocess_run(["schtasks", "/Query", "/TN", COMPANION_TASK_NAME], timeout=5)
            result = res.returncode == 0
        except Exception:
            result = False

    with _TASK_CACHE_LOCK:
        _TASK_INSTALLED_CACHE = (result, now)
    return result


def _safe_path_str(p: Path) -> str:
    s = str(p.resolve())
    if any(ch in s for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"路径包含非法控制字符：{s!r}")
    return s


def _ps_single_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _build_companion_task_xml(
    *,
    command: str,
    arguments: str,
    working_dir: str,
    user_id: str | None = None,
) -> str:
    """生成电池兼容、不限时、带 3 秒登录延迟且直接执行无黑框 GUI 程序的计划任务 XML。"""
    principal_user = (
        f"      <UserId>{_xml_escape(user_id)}</UserId>\n" if user_id else ""
    )
    return (
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        "  <RegistrationInfo>\n"
        "    <Description>SmartTun v2rayN seamless companion background service</Description>\n"
        "  </RegistrationInfo>\n"
        "  <Triggers>\n"
        "    <LogonTrigger>\n"
        "      <Enabled>true</Enabled>\n"
        "      <Delay>PT3S</Delay>\n"
        "    </LogonTrigger>\n"
        "  </Triggers>\n"
        "  <Principals>\n"
        '    <Principal id="Author">\n'
        f"{principal_user}"
        "      <LogonType>InteractiveToken</LogonType>\n"
        "      <RunLevel>HighestAvailable</RunLevel>\n"
        "    </Principal>\n"
        "  </Principals>\n"
        "  <Settings>\n"
        "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n"
        "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n"
        "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n"
        "    <AllowHardTerminate>true</AllowHardTerminate>\n"
        "    <StartWhenAvailable>true</StartWhenAvailable>\n"
        "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n"
        "    <AllowStartOnDemand>true</AllowStartOnDemand>\n"
        "    <Enabled>true</Enabled>\n"
        "    <Hidden>false</Hidden>\n"
        "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n"
        "    <Priority>7</Priority>\n"
        "  </Settings>\n"
        '  <Actions Context="Author">\n'
        "    <Exec>\n"
        f"      <Command>{_xml_escape(command)}</Command>\n"
        f"      <Arguments>{_xml_escape(arguments)}</Arguments>\n"
        f"      <WorkingDirectory>{_xml_escape(working_dir)}</WorkingDirectory>\n"
        "    </Exec>\n"
        "  </Actions>\n"
        "</Task>\n"
    )


def install_companion_task(project_root: Path) -> tuple[bool, str]:
    """注册高权限 Windows 登录计划任务，实现“打开原版 v2rayN 自动无感唤醒 SmartTun”。"""
    if sys.platform != "win32":
        return False, "仅支持 Windows 系统"

    launchers_dir = default_runtime_dir() / "launchers"
    launchers_dir.mkdir(parents=True, exist_ok=True)
    xml_path = launchers_dir / "smarttun_companion_task.xml"

    if getattr(sys, "frozen", False):
        exe_path = Path(sys.executable)
        command = _safe_path_str(exe_path)
        arguments = "start --companion --no-browser --foreground"
        working_dir = _safe_path_str(exe_path.parent)
    else:
        py_exe = _find_pythonw_or_python()
        command = _safe_path_str(py_exe)
        arguments = "-m smarttun start --companion --no-browser --foreground"
        working_dir = _safe_path_str(project_root)

    domain = os.environ.get("USERDOMAIN", "").strip()
    username = os.environ.get("USERNAME", "").strip()
    user_id = f"{domain}\\{username}" if (domain and username) else (username or None)

    # SmartTun.exe (--windowed) 与 pythonw.exe 本身均为无黑框 GUI 程序，直接通过 Task XML 启动：
    # 1. 无需 wscript.exe / .vbs 中转（更可靠、减少杀软误报、任务管理器直接显示 SmartTun.exe）；
    # 2. 关闭电池限制与 72 小时超时，笔记本插电/拔电开机都能稳定后台待机。
    xml_content = _build_companion_task_xml(
        command=command,
        arguments=arguments,
        working_dir=working_dir,
        user_id=user_id,
    )
    xml_path.write_text(xml_content, encoding="utf-16")

    res = _hidden_subprocess_run(
        [
            "schtasks",
            "/Create",
            "/F",
            "/TN",
            COMPANION_TASK_NAME,
            "/XML",
            str(xml_path),
        ],
        timeout=10,
    )
    _invalidate_companion_task_cache()
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or "").strip()
        return False, f"注册计划任务失败（请以管理员权限操作）：{detail}"
    return True, f"已开启无感伴生模式（计划任务 {COMPANION_TASK_NAME}），以后打开原版 v2rayN 即自动生效。"


def uninstall_companion_task() -> tuple[bool, str]:
    """卸载 Windows 计划任务 `SmartTunCompanion`。"""
    if sys.platform != "win32":
        return False, "仅支持 Windows 系统"
    res = _hidden_subprocess_run(
        ["schtasks", "/Delete", "/F", "/TN", COMPANION_TASK_NAME],
        timeout=10,
    )
    _invalidate_companion_task_cache()
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or "").strip()
        return False, f"卸载计划任务失败：{detail}"
    return True, "已关闭开机随 v2rayN 无感伴生模式。"


def install_v2rayn_launcher(
    project_root: Path,
    *,
    v2rayn_dir: str | None = None,
    create_desktop_shortcut: bool = True,
) -> tuple[Path, Path | None]:
    """保留：生成桌面一键联动快捷方式（适合不想注册计划任务的便携用户）。"""
    status = detect_v2rayn(preferred_dir=v2rayn_dir, scan_processes=False)
    v2_dir = (
        Path(status.install_dir)
        if status.install_dir
        else (Path(v2rayn_dir) if v2rayn_dir else None)
    )
    if v2_dir is None or not (v2_dir / "v2rayN.exe").exists():
        raise FileNotFoundError(
            "未找到 v2rayN.exe，请先通过 `--v2rayn-dir` 指定你的 v2rayN 安装目录。"
        )

    v2_exe = v2_dir / "v2rayN.exe"
    launchers_dir = default_runtime_dir() / "launchers"
    launchers_dir.mkdir(parents=True, exist_ok=True)
    ps1_path = launchers_dir / "launch_v2rayn_smarttun.ps1"

    ps_v2_exe = _ps_single_quote(_safe_path_str(v2_exe))
    ps_v2_dir = _ps_single_quote(_safe_path_str(v2_dir))
    if getattr(sys, "frozen", False):
        exe_path = Path(sys.executable)
        ps_proj = _ps_single_quote(_safe_path_str(exe_path.parent))
        ps_target = _ps_single_quote(_safe_path_str(exe_path))
        ps_args_expr = "@('start', '--follow-v2rayn', '--foreground')"
    else:
        python_exe = _find_pythonw_or_python()
        ps_proj = _ps_single_quote(_safe_path_str(project_root))
        ps_target = _ps_single_quote(_safe_path_str(python_exe))
        ps_args_expr = "@('-m', 'smarttun', 'start', '--follow-v2rayn', '--foreground')"

    ps1_content = f"""# 自动生成：同时启动 v2rayN 与管理员权限 SmartTun（智能 TUN 伴侣）
$ErrorActionPreference = 'SilentlyContinue'

$V2Exe = {ps_v2_exe}
$V2Dir = {ps_v2_dir}
$ProjectDir = {ps_proj}
$SmartTunExe = {ps_target}

if (-not (Get-Process -Name 'v2rayN' -ErrorAction SilentlyContinue)) {{
    Start-Process -FilePath $V2Exe -WorkingDirectory $V2Dir
    Start-Sleep -Milliseconds 1500
}}

$ArgsList = {ps_args_expr}
Start-Process -FilePath $SmartTunExe -ArgumentList $ArgsList -WorkingDirectory $ProjectDir -Verb RunAs -WindowStyle Hidden
"""
    ps1_path.write_text(ps1_content, encoding="utf-8-sig")

    shortcut_path: Path | None = None
    if create_desktop_shortcut and sys.platform == "win32":
        desktop = Path.home() / "Desktop"
        if desktop.exists():
            shortcut_path = desktop / "v2rayN (智能TUN版).lnk"
            ps_lnk = _ps_single_quote(_safe_path_str(shortcut_path))
            ps_script = _ps_single_quote(_safe_path_str(ps1_path))
            mk_lnk = (
                "$ws = New-Object -ComObject WScript.Shell; "
                f"$sc = $ws.CreateShortcut({ps_lnk}); "
                "$sc.TargetPath = 'powershell.exe'; "
                f"$sc.Arguments = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ' + '\"' + {ps_script} + '\"'; "
                f"$sc.WorkingDirectory = {ps_proj}; "
                f"$sc.IconLocation = {ps_v2_exe} + ',0'; "
                "$sc.Description = '同时启动 v2rayN 与 SmartTun 单进程智能接管伴侣'; "
                "$sc.Save()"
            )
            _hidden_subprocess_run(
                ["powershell", "-NoProfile", "-Command", mk_lnk],
                timeout=12,
            )
            if not shortcut_path.exists():
                shortcut_path = None

    return ps1_path, shortcut_path
