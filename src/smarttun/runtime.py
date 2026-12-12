"""统一运行时控制器 `SmartTunRuntime`：串联配置、v2rayN 联动、诊断与单进程拦截引擎。"""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable
from pathlib import Path

import psutil

from smarttun.analyzer.collector import PsutilPollingCollector
from smarttun.analyzer.geoip import GeoIPClassifier
from smarttun.analyzer.process_tracker import ProcessTracker
from smarttun.analyzer.scorer import BypassAnalyzer
from smarttun.app_identity import get_default_identity_resolver
from smarttun.config import ConfigManager
from smarttun.interceptor.engine import InterceptEngine
from smarttun.models import (
    AppIdentity,
    AppPolicy,
    AppRule,
    DiagnosisReport,
    FlowEvent,
    InterceptStats,
    V2RayNStatus,
)
from smarttun.v2rayn.detector import (
    detect_v2rayn,
    read_v2rayn_node_info,
    test_proxy_node_latency,
)

EventListener = Callable[[str, dict], None]


class SmartTunRuntime:
    """面向 Web UI / 系统托盘 / CLI 的单一事实来源运行时。"""

    def __init__(
        self,
        config_path: Path | None = None,
        v2rayn_dir_override: str | None = None,
        *,
        auto_detect_v2rayn: bool = True,
    ) -> None:
        self.config_manager = ConfigManager(config_path)
        if v2rayn_dir_override:
            self.config_manager.config.v2rayn_dir = v2rayn_dir_override
        self.identity_resolver = get_default_identity_resolver()

        self._listeners_lock = threading.Lock()
        self._listeners: list[EventListener] = []

        self.v2rayn_status = V2RayNStatus()
        if auto_detect_v2rayn:
            self.refresh_v2rayn(sync_to_config=True)

        mmdb_path = self.config_manager.config.geoip_mmdb_path or self.v2rayn_status.geoip_mmdb_path
        self.geoip = GeoIPClassifier(mmdb_path)
        self.engine = InterceptEngine(
            config_manager=self.config_manager,
            geoip=self.geoip,
            on_recommendation=self._on_recommendation,
            on_flow=self._on_flow,
            on_upstream_change=self._on_upstream_change,
        )
        self._companion_stop = threading.Event()
        self._companion_thread: threading.Thread | None = None
        self.companion_mode: bool = False
        self._v2rayn_sync_lock = threading.Lock()
        self._v2rayn_node_check_ts: float = 0.0
        self._v2rayn_files_sig: tuple[float, float, float] = (0.0, 0.0, 0.0)
        self._live_node_delay_ms: int | None = None

    def add_listener(self, fn: EventListener) -> None:
        with self._listeners_lock:
            self._listeners.append(fn)

    def remove_listener(self, fn: EventListener) -> None:
        with self._listeners_lock:
            if fn in self._listeners:
                self._listeners.remove(fn)

    def _broadcast(self, event_type: str, payload: dict) -> None:
        with self._listeners_lock:
            listeners = list(self._listeners)
        for fn in listeners:
            try:
                fn(event_type, payload)
            except Exception:
                pass

    def _on_recommendation(self, report: DiagnosisReport) -> None:
        if report.identity is None:
            try:
                report.identity = self.resolve_app_identity(report.exe_name, report.exe_path)
                if not report.exe_path and report.identity.exe_path:
                    report.exe_path = report.identity.exe_path
            except Exception:
                pass
        self._broadcast("recommendation", report.model_dump())

    def _on_flow(self, event: FlowEvent) -> None:
        self._broadcast("flow", event.model_dump())

    def _on_upstream_change(self, ready: bool, _latency: float | None) -> None:
        if ready:
            try:
                self.refresh_v2rayn(sync_to_config=True)
            except Exception:
                pass
        self._broadcast("stats", self.engine.get_stats().model_dump())
        self._broadcast("upstream_change", {"ready": ready})

    def refresh_v2rayn(self, *, sync_to_config: bool = True) -> V2RayNStatus:
        """重新探测 v2rayN 并按需同步本地代理端口与 `Country.mmdb` 路径。"""
        cfg = self.config_manager.config
        status = detect_v2rayn(preferred_dir=cfg.v2rayn_dir)
        self.v2rayn_status = status

        if sync_to_config and status.found:
            cfg.v2rayn_dir = status.install_dir
            cfg.upstream_host = status.proxy_host
            cfg.upstream_port = status.proxy_port
            if status.geoip_mmdb_path:
                cfg.geoip_mmdb_path = status.geoip_mmdb_path
                if hasattr(self, "geoip"):
                    self.geoip.close()
                    self.geoip = GeoIPClassifier(status.geoip_mmdb_path)
                    if hasattr(self, "engine"):
                        self.engine.geoip = self.geoip
                        self.engine.analyzer.geoip = self.geoip
            self.config_manager.save()
            if hasattr(self, "engine"):
                self.engine.reload_config()

        self._broadcast("v2rayn_status", status.model_dump())
        return status

    def sync_v2rayn_node_if_changed(self) -> None:
        """轻量检查 v2rayN 配置/数据库修改时间，在用户切换节点或测速后自动同步展示信息。"""
        with self._v2rayn_sync_lock:
            now = time.monotonic()
            if (now - self._v2rayn_node_check_ts) < 3.0:
                return
            self._v2rayn_node_check_ts = now

            install_dir_str = self.v2rayn_status.install_dir or self.config_manager.config.v2rayn_dir
            if not install_dir_str:
                return
            install_dir = Path(install_dir_str)
            cfg_file = install_dir / "guiConfigs" / "guiNConfig.json"
            db_file = install_dir / "guiConfigs" / "guiNDB.db"
            wal_file = install_dir / "guiConfigs" / "guiNDB.db-wal"
            try:
                sig = (
                    cfg_file.stat().st_mtime if cfg_file.exists() else 0.0,
                    db_file.stat().st_mtime if db_file.exists() else 0.0,
                    wal_file.stat().st_mtime if wal_file.exists() else 0.0,
                )
            except OSError:
                return

            if sig != self._v2rayn_files_sig or self.v2rayn_status.active_node is None:
                old_remarks = (
                    self.v2rayn_status.active_node.remarks
                    if self.v2rayn_status.active_node
                    else ""
                )
                node = read_v2rayn_node_info(install_dir)
                self._v2rayn_files_sig = sig
                if node is not None:
                    # 若切换了新节点，清空旧的实测延迟，避免把旧节点延迟错显示在新节点上
                    if node.remarks != old_remarks:
                        self._live_node_delay_ms = None
                    elif self._live_node_delay_ms is not None:
                        node.live_delay_ms = self._live_node_delay_ms
                    self.v2rayn_status.active_node = node

    def test_active_node_latency(self) -> int | None:
        """经由本地 v2rayN 代理发起 204 真实端到端节点测速，并更新当前节点延迟。"""
        cfg = self.config_manager.config
        delay = test_proxy_node_latency(cfg.upstream_host, cfg.upstream_port)
        with self._v2rayn_sync_lock:
            self._live_node_delay_ms = delay
            if self.v2rayn_status.active_node is not None:
                self.v2rayn_status.active_node.live_delay_ms = delay
        return delay

    def start(self, *, readonly_only: bool = False) -> InterceptStats:
        stats = self.engine.start(readonly_only=readonly_only)
        self._broadcast("stats", stats.model_dump())
        return stats

    def start_companion(self, *, readonly_only: bool = False) -> InterceptStats:
        """无感伴生模式：平时随系统静默待机，检测到 v2rayN.exe 启动即自动唤醒接管，退出即自动休眠。"""
        self.companion_mode = True
        self._companion_stop.clear()
        self.engine.start_upstream_probe()

        def _is_v2rayn_alive() -> bool:
            for proc in psutil.process_iter(attrs=["name"]):
                try:
                    if (proc.info.get("name") or "").lower() == "v2rayn.exe":
                        return True
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
            return False

        if _is_v2rayn_alive():
            self.refresh_v2rayn(sync_to_config=True)
            stats = self.engine.start(readonly_only=readonly_only)
        else:
            self.engine.set_companion_standby(True)
            stats = self.engine.get_stats()

        def _watch() -> None:
            while not self._companion_stop.wait(1.5):
                alive = _is_v2rayn_alive()
                eng_running = self.engine.get_stats().running
                if alive and not eng_running:
                    self.refresh_v2rayn(sync_to_config=True)
                    self.engine.start(readonly_only=readonly_only)
                    self._broadcast("stats", self.engine.get_stats().model_dump())
                    self._broadcast("companion_wake", {"v2rayn_running": True})
                elif (not alive) and eng_running:
                    self.engine.stop(keep_probe=True)
                    self.engine.set_companion_standby(True)
                    self._broadcast("stats", self.engine.get_stats().model_dump())
                    self._broadcast("companion_sleep", {"v2rayn_running": False})

        self._companion_thread = threading.Thread(
            target=_watch, name="smarttun-companion-watcher", daemon=True
        )
        self._companion_thread.start()
        self._broadcast("stats", stats.model_dump())
        return stats

    def enable_companion_live(self, *, readonly_only: bool = False) -> None:
        """在当前已运行的 SmartTun 进程内立刻启用伴生监听（无需重启电脑或重启软件）。"""
        if self._companion_thread and self._companion_thread.is_alive():
            self.companion_mode = True
            return
        self.start_companion(readonly_only=readonly_only)

    def disable_companion_live(self) -> None:
        """关闭当前进程的伴生监听，若此前处于待机态则恢复正常运行。"""
        self.companion_mode = False
        self._companion_stop.set()
        if self._companion_thread and self._companion_thread.is_alive():
            self._companion_thread.join(timeout=2.5)
            self._companion_thread = None
        if not self.engine.get_stats().running:
            self.engine.set_companion_standby(False)
            self.engine.start()
            self._broadcast("stats", self.engine.get_stats().model_dump())

    def stop(self) -> None:
        self._companion_stop.set()
        if self._companion_thread and self._companion_thread.is_alive():
            self._companion_thread.join(timeout=2.5)
            self._companion_thread = None
        self.engine.stop()
        self.geoip.close()

    def set_rule(self, rule: AppRule) -> AppRule:
        if not rule.exe_path:
            rule.exe_path = self.resolve_exe_path(rule.exe_name)
        self.config_manager.config.set_rule(rule)
        self.config_manager.save()
        self.engine.reload_config()
        self._broadcast("rules_updated", {"exe_name": rule.exe_name, "policy": rule.policy.value})
        return rule

    def set_policy(self, exe_name: str, policy: AppPolicy, exe_path: str | None = None) -> AppRule:
        resolved_path = exe_path or self.resolve_exe_path(exe_name)
        rule = self.config_manager.config.set_policy(exe_name, policy, exe_path=resolved_path)
        self.config_manager.save()
        self.engine.reload_config()
        self._broadcast("rules_updated", {"exe_name": rule.exe_name, "policy": rule.policy.value})
        return rule

    def remove_rule(self, exe_name: str) -> bool:
        removed = self.config_manager.config.remove_rule(exe_name)
        if removed:
            self.config_manager.save()
            self.engine.reload_config()
            self._broadcast("rules_updated", {"exe_name": exe_name.lower(), "removed": True})
        return removed

    def update_settings(
        self,
        *,
        upstream_host: str | None = None,
        upstream_port: int | None = None,
        force_proxy_upstream_port: int | None = None,
        v2rayn_dir: str | None = None,
        remote_dns_server: str | None = None,
        auto_recommend_threshold: int | None = None,
        notify_on_recommendation: bool | None = None,
        strict_kill_switch: bool | None = None,
        companion_popup_on_v2rayn: bool | None = None,
        ui_language: str | None = None,
        ui_theme: str | None = None,
    ) -> None:
        cfg = self.config_manager.config
        if upstream_host is not None:
            cfg.upstream_host = upstream_host
        if upstream_port is not None:
            cfg.upstream_port = upstream_port
        if force_proxy_upstream_port is not None:
            cfg.force_proxy_upstream_port = force_proxy_upstream_port or None
        if v2rayn_dir is not None:
            cfg.v2rayn_dir = v2rayn_dir or None
        if remote_dns_server is not None:
            cfg.remote_dns_server = remote_dns_server
        if auto_recommend_threshold is not None:
            cfg.auto_recommend_threshold = max(20, min(100, auto_recommend_threshold))
            self.engine.analyzer.recommend_threshold = cfg.auto_recommend_threshold
        if notify_on_recommendation is not None:
            cfg.notify_on_recommendation = notify_on_recommendation
        if strict_kill_switch is not None:
            cfg.strict_kill_switch = strict_kill_switch
        if companion_popup_on_v2rayn is not None:
            cfg.companion_popup_on_v2rayn = companion_popup_on_v2rayn
        if ui_language in ("zh", "en"):
            cfg.ui_language = ui_language  # type: ignore[assignment]
        if ui_theme in ("light", "dark"):
            cfg.ui_theme = ui_theme  # type: ignore[assignment]
        self.config_manager.save()
        self.engine.reload_config()
        self.engine.probe_upstream_now()

    async def run_doctor(self, exe_name: str, duration: float = 10.0) -> DiagnosisReport:
        """对指定程序执行一次主动联网体检（普通权限也可直接运行）。"""
        target = exe_name.strip().lower()
        if not target.endswith(".exe"):
            target_with_ext = f"{target}.exe"
        else:
            target_with_ext = target

        cfg = self.config_manager.config
        temp_tracker = ProcessTracker()
        temp_analyzer = BypassAnalyzer(
            geoip=self.geoip,
            proxy_host=cfg.upstream_host,
            proxy_port=cfg.upstream_port,
            recommend_threshold=cfg.auto_recommend_threshold,
            excluded_processes=cfg.normalized_exclusions() - {target, target_with_ext},
        )
        collector = PsutilPollingCollector(
            tracker=temp_tracker,
            on_observation=temp_analyzer.ingest,
            poll_interval=0.2,
            target_exe_filter=target.removesuffix(".exe"),
        )
        collector.start()
        try:
            await asyncio.sleep(max(1.0, min(duration, 60.0)))
        finally:
            collector.stop()

        report = temp_analyzer.get_report(target_with_ext) or temp_analyzer.get_report(target)
        if report is None:
            reports = temp_analyzer.list_reports()
            if reports:
                report = reports[0]
        if report is None:
            report = DiagnosisReport(
                exe_name=target_with_ext,
                verdict="inconclusive",
                recommended_policy=AppPolicy.DIRECT_BYPASS,
                confidence=0.2,
                score=0,
                reasons=[
                    f"在 {duration:.0f} 秒内未观测到 {target_with_ext} 发起新的外网连接，"
                    "请确认程序正在运行并在体检期间触发登录/联网动作。"
                ],
                updated_at=time.time(),
            )
        report.identity = await asyncio.to_thread(
            self.resolve_app_identity, report.exe_name, report.exe_path
        )
        if not report.exe_path and report.identity.exe_path:
            report.exe_path = report.identity.exe_path
        return report

    def list_running_apps(self) -> list[dict]:
        """列出当前本机运行中的软件，并智能区分“用户桌面软件”与“Windows 系统底层进程”。"""
        excluded = self.config_manager.config.normalized_exclusions()
        seen: dict[str, dict] = {}
        for proc in psutil.process_iter(attrs=["pid", "name", "exe"]):
            try:
                name = (proc.info.get("name") or "").lower()
                if not name or name in excluded:
                    continue
                exe_path = proc.info.get("exe")
                if name not in seen:
                    seen[name] = {
                        "exe_name": name,
                        "exe_path": exe_path,
                        "pid_count": 1,
                    }
                else:
                    seen[name]["pid_count"] += 1
                    if not seen[name]["exe_path"] and exe_path:
                        seen[name]["exe_path"] = exe_path
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        items: list[dict] = []
        for entry in seen.values():
            p_low = (entry["exe_path"] or "").lower()
            is_system_noise = (
                not p_low
                or p_low.startswith(r"c:\windows\system32")
                or p_low.startswith(r"c:\windows\syswow64")
                or p_low.startswith(r"c:\windows\systemapps")
                or p_low.startswith(r"c:\windows\immersivecontrolpanel")
                or r"\windows\servicing\\" in p_low
            )
            # 生成简洁目录提示（如 Program Files\Spotify 或 AppData\Local\Programs）
            folder_hint = ""
            if entry["exe_path"]:
                parts = Path(entry["exe_path"]).parent.parts
                folder_hint = "\\".join(parts[-2:]) if len(parts) >= 2 else str(Path(entry["exe_path"]).parent)

            ident = self.resolve_app_identity(entry["exe_name"], entry["exe_path"])
            if not entry["exe_path"] and ident.exe_path:
                entry["exe_path"] = ident.exe_path
                parts = Path(ident.exe_path).parent.parts
                folder_hint = "\\".join(parts[-2:]) if len(parts) >= 2 else str(Path(ident.exe_path).parent)

            entry["is_user_app"] = not is_system_noise
            entry["folder_hint"] = folder_hint
            entry["display_name"] = ident.display_name
            entry["vendor"] = ident.vendor
            entry["vendor_key"] = ident.vendor_key
            entry["category"] = ident.category
            entry["category_label_zh"] = ident.category_label_zh
            entry["category_label_en"] = ident.category_label_en
            items.append(entry)

        # 用户软件排最前面，其次按名称排序
        items.sort(key=lambda x: (not x["is_user_app"], x["exe_name"]))
        return items

    def resolve_app_identity(self, exe_name: str, exe_path: str | None = None) -> AppIdentity:
        """零成本解析任意进程名的真实产品名、厂商、类别与官方图标源。"""
        resolved_path = exe_path or self.resolve_exe_path(exe_name)
        return self.identity_resolver.resolve(exe_name, resolved_path)

    def resolve_exe_path(self, exe_name: str) -> str | None:
        """根据进程名查找已知、正在运行或 Windows 服务注册表中的 `.exe` 绝对路径。"""
        key = exe_name.strip().lower()
        rule = self.config_manager.config.get_rule(key)
        if rule and rule.exe_path and Path(rule.exe_path).exists():
            return rule.exe_path
        report = self.engine.analyzer.get_report(key)
        if report and report.exe_path and Path(report.exe_path).exists():
            return report.exe_path
        for proc in psutil.process_iter(attrs=["name", "exe"]):
            try:
                if (proc.info.get("name") or "").lower() == key:
                    p = proc.info.get("exe")
                    if p and Path(p).exists():
                        return p
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return self.identity_resolver.resolve_service_exe_path(key)
