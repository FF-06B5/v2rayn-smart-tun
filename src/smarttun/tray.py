"""Windows 系统托盘图标与桌面通知（基于 pystray + Pillow）。

双击启动后静默停靠在右下角托盘（紧挨 v2rayN）：
- 绿色图标：WinDivert 单进程透明接管运行中
- 蓝色图标：普通权限只读观测模式
- 灰色图标：已暂停拦截
当后台自动分析引擎发现新的“绕过代理直连海外软件”时，弹出 Windows 原生通知提醒。
"""

from __future__ import annotations

import sys
import threading
from collections.abc import Callable
from pathlib import Path

import pystray

from smarttun.icons import render_app_icon_rgba
from smarttun.interceptor.driver_setup import is_admin, relaunch_as_admin
from smarttun.launcher import is_fullscreen_app_active, open_dashboard_window, relaunch_current_app
from smarttun.runtime import SmartTunRuntime


def _make_tray_icon_image(effective_state: str):
    """复用高清抗锯齿品牌图标作为托盘图标，与任务栏图标风格完全统一。"""
    return render_app_icon_rgba(64, state=effective_state)


class SmartTunTray:
    """Windows 托盘控制器。"""

    def __init__(
        self,
        runtime: SmartTunRuntime,
        dashboard_url: str,
        on_quit: Callable[[], None],
        *,
        on_open_window: Callable[[], None] | None = None,
    ) -> None:
        self.runtime = runtime
        self.dashboard_url = dashboard_url
        self.on_quit = on_quit
        self._on_open_window = on_open_window
        self._icon: pystray.Icon | None = None
        self._last_icon_state: str | None = None
        self._listener = self._handle_runtime_event

    def _notify_async(self, message: str, title: str) -> None:
        if self._icon is None:
            return
        # 游戏全屏免打扰：处于全屏游戏或演示模式时绝不弹通知抢焦点
        if is_fullscreen_app_active():
            return
        icon = self._icon

        def _send() -> None:
            try:
                icon.notify(message, title=title)
            except Exception:
                pass

        threading.Thread(target=_send, daemon=True).start()

    def _handle_runtime_event(self, event_type: str, payload: dict) -> None:
        if self._icon is None:
            return
        if event_type == "recommendation" and self.runtime.config_manager.config.notify_on_recommendation:
            exe = payload.get("exe_name", "未知软件")
            reasons = payload.get("reasons") or []
            detail = reasons[0] if reasons else "检测到绕过系统代理直连海外流量"
            self._notify_async(
                f"{exe}：{detail}\n点击托盘打开控制面板一键接管。",
                title="SmartTun 发现需接管软件",
            )
        elif event_type == "companion_wake":
            self._notify_async(
                "已检测到 v2rayN 启动，单进程智能接管已自动就绪。",
                title="SmartTun 自动伴生已激活",
            )
            threading.Thread(target=self._refresh_icon, daemon=True).start()
        elif event_type in ("stats", "upstream_change"):
            threading.Thread(target=self._refresh_icon, daemon=True).start()

    def _refresh_icon(self) -> None:
        icon = self._icon
        if icon is None:
            return
        try:
            stats = self.runtime.engine.get_stats()
            if stats.effective_state == self._last_icon_state:
                return
            self._last_icon_state = stats.effective_state
            icon.icon = _make_tray_icon_image(stats.effective_state)
            state_text = {
                "active": "接管已生效",
                "waiting_upstream": "等待 v2rayN 启动",
                "companion_standby": "伴生待机（等待 v2rayN）",
                "readonly": "只读诊断模式",
                "paused": "已暂停接管",
                "stopped": "已停止",
            }.get(stats.effective_state, stats.effective_state)
            icon.title = f"SmartTun · {state_text}"
        except Exception:
            pass

    def _open_dashboard(self, _icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        if self._on_open_window is not None:
            self._on_open_window()
        else:
            open_dashboard_window(self.dashboard_url)

    def _toggle_pause(self, _icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        self.runtime.engine.set_paused(not self.runtime.engine.paused)
        self._refresh_icon()

    def _rescan_v2rayn(self, _icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        status = self.runtime.refresh_v2rayn(sync_to_config=True)
        if self._icon is not None:
            msg = (
                f"已联动 v2rayN（端口 {status.proxy_port}）"
                if status.found
                else "未找到 v2rayN，保持通用本地 SOCKS5 配置"
            )
            self._notify_async(msg, title="SmartTun 环境同步")

    def _elevate(self, _icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        relaunch_args = ["start", "--foreground", "--replace"] if getattr(sys, "frozen", False) else ["start", "--replace"]
        if relaunch_as_admin(relaunch_args):
            self._quit(_icon, _item)

    def _restart(self, _icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        project_root = (
            Path(sys.executable).parent
            if getattr(sys, "frozen", False)
            else Path(__file__).resolve().parents[2]
        )
        if relaunch_current_app(project_root, companion=self.runtime.companion_mode):
            self._quit(_icon, _item)

    def _quit(self, icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        self.runtime.remove_listener(self._listener)
        icon.stop()
        self.on_quit()

    def _build_icon(self) -> pystray.Icon:
        stats = self.runtime.engine.get_stats()
        menu_items = [
            pystray.MenuItem("打开 SmartTun 主界面", self._open_dashboard, default=True),
            pystray.MenuItem(
                lambda _item: "恢复单进程接管" if self.runtime.engine.paused else "暂停单进程接管",
                self._toggle_pause,
            ),
            pystray.MenuItem("重新探测 v2rayN", self._rescan_v2rayn),
        ]
        if not is_admin():
            menu_items.append(pystray.MenuItem("以管理员身份重启（开启接管）", self._elevate))
        menu_items.append(pystray.MenuItem("重启 SmartTun", self._restart))
        menu_items.append(pystray.Menu.SEPARATOR)
        menu_items.append(pystray.MenuItem("退出 SmartTun", self._quit))

        icon = pystray.Icon(
            "v2rayn-smart-tun",
            icon=_make_tray_icon_image(stats.effective_state),
            title="SmartTun",
            menu=pystray.Menu(*menu_items),
        )
        self._icon = icon
        self.runtime.add_listener(self._listener)
        self._refresh_icon()
        return icon

    def start_detached(self) -> None:
        """在后台线程启动托盘（用于把主线程让给原生 pywebview 桌面窗口）。"""
        icon = self._build_icon()
        icon.run_detached()

    def stop(self) -> None:
        self.runtime.remove_listener(self._listener)
        if self._icon is not None:
            try:
                self._icon.stop()
            except Exception:
                pass

    def run_blocking(self) -> None:
        """在主线程阻塞运行 Windows 托盘消息循环（浏览器降级模式使用）。"""
        icon = self._build_icon()
        icon.run()
