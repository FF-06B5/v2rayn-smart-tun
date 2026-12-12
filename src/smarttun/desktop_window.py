"""原生 Windows 11 桌面窗口容器（基于 pywebview + Edge WebView2）。

彻底解决“像浏览器弹窗、任务栏是灰白地球图标、托盘点两下开两个窗口”三大问题：
1. 调用 `SetCurrentProcessExplicitAppUserModelID` + `WM_SETICON` 设置专属高清 `.ico` 品牌图标；
2. 无边框一体化标题栏（`frameless=True`）+ Win11 原生圆角（`DWMWA_WINDOW_CORNER_PREFERENCE`）；
3. 禁用网页文本拖选与缩放，点右上角 `×` 自动收进系统托盘而非退出；
4. 整个程序生命周期只持有一个窗口实例，托盘点十次也永远只置顶唤醒这一个窗口。
"""

from __future__ import annotations

import ctypes
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

from smarttun.config import default_runtime_dir
from smarttun.icons import ensure_app_ico

APP_USER_MODEL_ID = "SmartTun.Desktop.App"
WINDOW_TITLE = "SmartTun"


def set_windows_app_id(app_id: str = APP_USER_MODEL_ID) -> None:
    """为当前进程注册独立 Windows AppUserModelID，使任务栏显示专属 SmartTun 图标而非 Python/Edge。"""
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(app_id)
    except Exception:
        pass


def _find_own_hwnd(title_exact: str = WINDOW_TITLE) -> int | None:
    """仅查找属于当前进程 PID 的顶层原生窗口句柄。"""
    if sys.platform != "win32":
        return None
    import os

    my_pid = os.getpid()
    user32 = ctypes.windll.user32
    found: list[int] = []

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def _cb(hwnd: int, _lparam: int) -> bool:
        pid = ctypes.c_ulong(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value != my_pid:
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return True
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        if buf.value == title_exact:
            found.append(int(hwnd))
            return False
        return True

    try:
        user32.EnumWindows(_cb, 0)
    except Exception:
        return None
    return found[0] if found else None


def _apply_win11_native_chrome(hwnd: int, ico_path: Path, *, dark_mode: bool = False) -> None:
    """为无边框原生窗口设置高清任务栏/标题栏图标、Windows 11 原生圆角与暗色边框模式。"""
    if sys.platform != "win32" or not hwnd:
        return
    try:
        user32 = ctypes.windll.user32
        dwmapi = ctypes.windll.dwmapi

        # 1. Windows 11 原生圆角（DWMWA_WINDOW_CORNER_PREFERENCE = 33, DWMWCP_ROUND = 2）
        pref = ctypes.c_int(2)
        dwmapi.DwmSetWindowAttribute(
            ctypes.c_void_p(hwnd),
            ctypes.c_uint(33),
            ctypes.byref(pref),
            ctypes.sizeof(pref),
        )

        # 1.5 Windows 11 暗色窗口边框/阴影模式（DWMWA_USE_IMMERSIVE_DARK_MODE = 20）
        dark_val = ctypes.c_int(1 if dark_mode else 0)
        dwmapi.DwmSetWindowAttribute(
            ctypes.c_void_p(hwnd),
            ctypes.c_uint(20),
            ctypes.byref(dark_val),
            ctypes.sizeof(dark_val),
        )

        # 2. 通过 LoadImageW 加载多尺寸 .ico 并应用到 ICON_SMALL(0) 和 ICON_BIG(1)
        image_icon = 1
        lr_loadfromfile = 0x0010
        wm_seticon = 0x0080

        hicon_small = user32.LoadImageW(
            None, str(ico_path), image_icon, 16, 16, lr_loadfromfile
        )
        hicon_big = user32.LoadImageW(
            None, str(ico_path), image_icon, 48, 48, lr_loadfromfile
        )
        if hicon_small:
            user32.SendMessageW(ctypes.c_void_p(hwnd), wm_seticon, 0, hicon_small)
        if hicon_big:
            user32.SendMessageW(ctypes.c_void_p(hwnd), wm_seticon, 1, hicon_big)
    except Exception:
        pass


def _bring_hwnd_to_front(hwnd: int) -> None:
    if sys.platform != "win32" or not hwnd:
        return
    try:
        user32 = ctypes.windll.user32
        user32.ShowWindow(ctypes.c_void_p(hwnd), 9)  # SW_RESTORE
        try:
            user32.AllowSetForegroundWindow(-1)
        except Exception:
            pass
        user32.BringWindowToTop(ctypes.c_void_p(hwnd))
        user32.SetForegroundWindow(ctypes.c_void_p(hwnd))
    except Exception:
        pass


class _RECT(ctypes.Structure):
    _fields_ = [
        ("left", ctypes.c_long),
        ("top", ctypes.c_long),
        ("right", ctypes.c_long),
        ("bottom", ctypes.c_long),
    ]


class _POINT(ctypes.Structure):
    _fields_ = [
        ("x", ctypes.c_long),
        ("y", ctypes.c_long),
    ]


_VALID_RESIZE_DIRS: frozenset[str] = frozenset({"n", "s", "e", "w", "ne", "nw", "se", "sw"})


class _WindowJsApi:
    """暴露给前端自定义无边框标题栏与边缘拉伸的原生窗口控制 API（window.pywebview.api.*）。"""

    def __init__(self, owner: SmartTunDesktopWindow) -> None:
        self._owner = owner

    def minimize(self) -> None:
        self._owner.minimize()

    def toggle_maximize(self) -> bool:
        return self._owner.toggle_maximize()

    def close_window(self) -> None:
        self._owner.hide_or_quit()

    def start_resize(self, direction: str) -> None:
        """响应四边与四角拖拽，执行无闪烁 8 方向原子拉伸。"""
        self._owner.start_resize(direction)

    def pick_exe_file(self) -> dict[str, str] | None:
        """弹出原生 Windows 文件选择器，让用户直接挑选尚未运行的 `.exe` 软件。"""
        return self._owner.pick_exe_file()

    def set_theme(self, theme: str) -> None:
        """同步切换 Windows 11 原生窗口暗色/浅色 DWM 属性。"""
        self._owner.set_theme(theme)

    def is_native_desktop(self) -> bool:
        return True


class SmartTunDesktopWindow:
    """单实例原生桌面窗口管理器。"""

    def __init__(
        self,
        url: str,
        *,
        hide_on_close: bool = True,
        start_hidden: bool = False,
        dark_mode: bool = False,
        on_exit: Callable[[], None] | None = None,
    ) -> None:
        self.url = url
        self.hide_on_close = hide_on_close
        self.start_hidden = start_hidden
        self._dark_mode = dark_mode
        self._on_exit = on_exit
        self._window = None
        self._hwnd: int | None = None
        self._maximized = False
        self._force_quit = False
        self._ico_path = ensure_app_ico(default_runtime_dir())
        self._lock = threading.Lock()
        self._resizing = False
        self._ready = False
        self._pending_show = False

    def _resolve_hwnd(self) -> int | None:
        if self._hwnd:
            return self._hwnd
        if self._window is not None:
            native = getattr(self._window, "native", None)
            if native is not None:
                try:
                    self._hwnd = int(native.Handle.ToInt64())
                    return self._hwnd
                except Exception:
                    pass
        self._hwnd = _find_own_hwnd(WINDOW_TITLE)
        return self._hwnd

    def _refresh_hwnd_and_chrome(self) -> None:
        for _ in range(12):
            hwnd = self._resolve_hwnd()
            if hwnd:
                _apply_win11_native_chrome(hwnd, self._ico_path, dark_mode=self._dark_mode)
                return
            time.sleep(0.1)

    def set_theme(self, theme: str) -> None:
        self._dark_mode = theme == "dark"
        hwnd = self._resolve_hwnd()
        if hwnd:
            _apply_win11_native_chrome(hwnd, self._ico_path, dark_mode=self._dark_mode)

    def start_resize(self, direction: str) -> None:
        """通过 Win32 GetCursorPos + SetWindowPos 实现 8 方向零闪烁原生拉伸。"""
        if sys.platform != "win32" or direction not in _VALID_RESIZE_DIRS:
            return
        if self._maximized or self._resizing:
            return
        hwnd = self._resolve_hwnd()
        if not hwnd:
            return

        user32 = ctypes.windll.user32
        rect = _RECT()
        start_pt = _POINT()
        if not user32.GetWindowRect(ctypes.c_void_p(hwnd), ctypes.byref(rect)):
            return
        if not user32.GetCursorPos(ctypes.byref(start_pt)):
            return

        try:
            dpi = user32.GetDpiForWindow(ctypes.c_void_p(hwnd))
            scale = max(1.0, dpi / 96.0)
        except Exception:
            scale = 1.0

        min_w = int(860 * scale)
        min_h = int(560 * scale)

        orig_l, orig_t, orig_r, orig_b = rect.left, rect.top, rect.right, rect.bottom
        sx, sy = start_pt.x, start_pt.y

        def _resize_loop() -> None:
            self._resizing = True
            vk_lbutton = 0x01
            swp_flags = 0x0004 | 0x0010  # SWP_NOZORDER | SWP_NOACTIVATE
            last_geom = (orig_l, orig_t, orig_r - orig_l, orig_b - orig_t)
            cur_pt = _POINT()
            try:
                while user32.GetAsyncKeyState(vk_lbutton) & 0x8000:
                    if not user32.GetCursorPos(ctypes.byref(cur_pt)):
                        break
                    dx = cur_pt.x - sx
                    dy = cur_pt.y - sy

                    new_l, new_t, new_r, new_b = orig_l, orig_t, orig_r, orig_b
                    if "e" in direction:
                        new_r = max(orig_l + min_w, orig_r + dx)
                    if "s" in direction:
                        new_b = max(orig_t + min_h, orig_b + dy)
                    if "w" in direction:
                        new_l = min(orig_r - min_w, orig_l + dx)
                    if "n" in direction:
                        new_t = min(orig_b - min_h, orig_t + dy)

                    geom = (new_l, new_t, new_r - new_l, new_b - new_t)
                    if geom != last_geom:
                        user32.SetWindowPos(
                            ctypes.c_void_p(hwnd),
                            0,
                            geom[0],
                            geom[1],
                            geom[2],
                            geom[3],
                            swp_flags,
                        )
                        last_geom = geom
                    time.sleep(0.008)
            finally:
                self._resizing = False

        threading.Thread(target=_resize_loop, name="smarttun-win-resize", daemon=True).start()

    def minimize(self) -> None:
        if self._window is not None:
            try:
                self._window.minimize()
            except Exception:
                pass

    def toggle_maximize(self) -> bool:
        if self._window is None:
            return False
        try:
            if self._maximized:
                self._window.restore()
                self._maximized = False
            else:
                self._window.maximize()
                self._maximized = True
        except Exception:
            pass
        return self._maximized

    def hide_or_quit(self) -> None:
        if self.hide_on_close and not self._force_quit:
            if self._window is not None:
                try:
                    self._window.hide()
                except Exception:
                    pass
        else:
            self.quit()

    def pick_exe_file(self) -> dict[str, str] | None:
        if self._window is None:
            return None
        try:
            import webview

            selected = self._window.create_file_dialog(
                webview.FileDialog.OPEN,
                allow_multiple=False,
                file_types=("Windows 应用程序 (*.exe)", "所有文件 (*.*)"),
            )
            if selected and len(selected) > 0:
                chosen = Path(selected[0])
                return {"exe_name": chosen.name.lower(), "exe_path": str(chosen)}
        except Exception:
            return None
        return None

    def show_and_focus(self) -> None:
        """从托盘、伴生唤醒或二次启动请求中唤醒并置顶这唯一一个原生窗口。"""
        with self._lock:
            if not self._ready or self._window is None:
                self._pending_show = True
                return
            self._pending_show = False
            try:
                self._window.show()
                self._window.restore()
            except Exception:
                pass
            hwnd = self._resolve_hwnd()
            if hwnd:
                _apply_win11_native_chrome(hwnd, self._ico_path, dark_mode=self._dark_mode)
                _bring_hwnd_to_front(hwnd)

    def quit(self) -> None:
        self._force_quit = True
        if self._window is not None:
            try:
                self._window.destroy()
            except Exception:
                pass

    def run_blocking(self) -> None:
        """在主线程运行 Windows 原生 Edge WebView2 事件循环（关闭时自动清理）。"""
        import webview

        set_windows_app_id(APP_USER_MODEL_ID)
        api = _WindowJsApi(self)

        window = webview.create_window(
            title=WINDOW_TITLE,
            url=self.url,
            js_api=api,
            width=1060,
            height=700,
            min_size=(860, 560),
            resizable=True,
            hidden=self.start_hidden,
            frameless=True,
            easy_drag=False,
            shadow=True,
            focus=not self.start_hidden,
            background_color="#0b0f19" if self._dark_mode else "#F3F6FB",
            text_select=False,
            zoomable=False,
        )
        self._window = window

        def _on_closing() -> bool:
            if self.hide_on_close and not self._force_quit:
                try:
                    window.hide()
                except Exception:
                    pass
                return False
            return True

        def _on_shown() -> None:
            threading.Thread(target=self._refresh_hwnd_and_chrome, daemon=True).start()

        window.events.closing += _on_closing
        window.events.shown += _on_shown

        def _on_gui_ready() -> None:
            should_show = False
            with self._lock:
                self._ready = True
                should_show = self._pending_show
            if should_show:
                self.show_and_focus()

        try:
            webview.start(
                func=_on_gui_ready,
                gui="edgechromium",
                debug=False,
                private_mode=False,
                icon=str(self._ico_path),
            )
        finally:
            if self._on_exit is not None:
                self._on_exit()
