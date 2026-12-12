"""阶段 M2 核心引擎：WinDivert 单进程透明接管编排器（真·不开全局 TUN）。

关键安全设计：
1. WinDivert NETWORK 层仅过滤 `ip and not loopback and outbound and (tcp or udp)`：
   - 所有从外网返回的正常入站包完全不经过 Python，零下载带宽损耗；
   - 我们重注入的反射包、DNS 回包、UDP 回包全部标记 `Outbound = 0`（入站），绝不触发二次自环；
   - `127.0.0.0/8` 回环流量直接被内核过滤器放行，因此本地 `AsyncTcpRelay -> v2rayN (10808)` 永不死循环。
2. 未命中接管规则（或标记为 `direct_bypass`）的其他进程：立即原样放行，系统不建任何虚拟网卡。
3. 优雅降级：若未以管理员运行或未下载 WinDivert 驱动，自动回落为只读诊断观测模式（`psutil`）。
"""

from __future__ import annotations

import asyncio
import ctypes
import threading
import time
from collections import deque
from collections.abc import Callable

from smarttun.analyzer.collector import (
    BaseSocketCollector,
    PsutilPollingCollector,
    WinDivertSocketCollector,
)
from smarttun.analyzer.geoip import GeoIPClassifier
from smarttun.analyzer.process_tracker import ProcessTracker
from smarttun.analyzer.scorer import BypassAnalyzer
from smarttun.config import ConfigManager
from smarttun.interceptor.driver_setup import find_windivert_dll, is_admin
from smarttun.interceptor.nat import DnsDomainCache, NatEntry, NatTable
from smarttun.interceptor.packet import (
    PROTO_TCP,
    PROTO_UDP,
    parse_ipv4_transport,
    rewrite_tcp_reflection_to_app,
    rewrite_tcp_reflection_to_local,
)
from smarttun.interceptor.relays import (
    AsyncDnsProxy,
    AsyncTcpRelay,
    AsyncUdpRelay,
    UpstreamConfig,
)
from smarttun.interceptor.socks5 import probe_socks5_upstream
from smarttun.interceptor.windivert_ffi import (
    WINDIVERT_ADDRESS,
    WINDIVERT_LAYER_NETWORK,
    WINDIVERT_MTU_MAX,
    WinDivertDLL,
)
from smarttun.models import (
    AppLiveStatus,
    AppPolicy,
    DiagnosisReport,
    FlowEvent,
    InterceptStats,
)

RecommendationHandler = Callable[[DiagnosisReport], None]
FlowHandler = Callable[[FlowEvent], None]
UpstreamChangeHandler = Callable[[bool, float | None], None]

# 仅过滤 IPv4、非回环、出站 TCP/UDP：入站包与 127.0.0.1 代理通信零干扰
NETWORK_FILTER_EXPR = "ip and not loopback and outbound and (tcp or udp)"


class InterceptEngine:
    """统一管理 M1 诊断采集器 + M2 WinDivert 单进程透明接管引擎。"""

    def __init__(
        self,
        config_manager: ConfigManager,
        geoip: GeoIPClassifier,
        *,
        on_recommendation: RecommendationHandler | None = None,
        on_flow: FlowHandler | None = None,
        on_upstream_change: UpstreamChangeHandler | None = None,
    ) -> None:
        self.config_manager = config_manager
        self.geoip = geoip
        self._external_on_recommendation = on_recommendation
        self._external_on_flow = on_flow
        self._external_on_upstream_change = on_upstream_change

        self.tracker = ProcessTracker()
        self.nat_table = NatTable()
        self.dns_cache = DnsDomainCache()

        cfg = self.config_manager.config
        self.analyzer = BypassAnalyzer(
            geoip=self.geoip,
            proxy_host=cfg.upstream_host,
            proxy_port=cfg.upstream_port,
            recommend_threshold=cfg.auto_recommend_threshold,
            excluded_processes=cfg.normalized_exclusions(),
            managed_processes=lambda: set(self.config_manager.config.rules.keys()),
            on_recommendation=self._handle_recommendation,
        )

        self._stats_lock = threading.Lock()
        self._stats = InterceptStats(
            is_admin=is_admin(),
            driver_ready=find_windivert_dll() is not None,
        )
        self._recent_flows: deque[FlowEvent] = deque(maxlen=200)
        self._app_live: dict[str, AppLiveStatus] = {}
        self._upstream_ready: bool = False
        self._upstream_latency_ms: float | None = None
        self._companion_standby: bool = False
        self._probe_stop = threading.Event()
        self._probe_thread: threading.Thread | None = None

        self._stop_event = threading.Event()
        self._paused = False
        self._rules_version = 1
        self._has_active_intercept_rules = any(
            r.policy in (AppPolicy.SMART_PROXY, AppPolicy.FORCE_PROXY)
            for r in cfg.rules.values()
        )
        self._cached_exclusions = cfg.normalized_exclusions()
        self._collector: BaseSocketCollector | None = None
        self._wd: WinDivertDLL | None = None
        self._net_handle: int | None = None
        self._net_send_lock = threading.Lock()
        self._net_thread: threading.Thread | None = None

        self._loop: asyncio.AbstractEventLoop | None = None
        self._loop_thread: threading.Thread | None = None
        self._tcp_relay: AsyncTcpRelay | None = None
        self._dns_proxy: AsyncDnsProxy | None = None
        self._udp_relay: AsyncUdpRelay | None = None

    def _handle_recommendation(self, report: DiagnosisReport) -> None:
        if self._external_on_recommendation is not None:
            try:
                self._external_on_recommendation(report)
            except Exception:
                pass

    def _emit_flow(self, event: FlowEvent) -> None:
        key = event.exe_name.lower()
        with self._stats_lock:
            self._recent_flows.append(event)
            if event.action in ("tcp_proxy", "dns_proxy", "quic_drop", "udp_proxy"):
                live = self._app_live.get(key)
                if live is None:
                    live = AppLiveStatus(exe_name=key)
                    self._app_live[key] = live
                live.total_connections += 1
                live.last_seen = event.timestamp
                live.last_target = event.target
                if event.domain:
                    live.last_domain = event.domain
        if self._external_on_flow is not None:
            try:
                self._external_on_flow(event)
            except Exception:
                pass

    def _add_bytes(self, sent: int, received: int) -> None:
        with self._stats_lock:
            self._stats.bytes_sent += sent
            self._stats.bytes_received += received

    def _add_app_bytes(self, rule_key: str, nbytes: int) -> None:
        now = time.time()
        key = rule_key.lower()
        with self._stats_lock:
            live = self._app_live.get(key)
            if live is None:
                live = AppLiveStatus(exe_name=key)
                self._app_live[key] = live
            live.bytes_transferred += nbytes
            live.last_seen = now

    def set_companion_standby(self, standby: bool) -> None:
        self._companion_standby = standby

    def probe_upstream_now(self) -> tuple[bool, float | None]:
        """立即探测一次上游 SOCKS5（如 v2rayN 127.0.0.1:10808）是否就绪。"""
        cfg = self.config_manager.config
        ready, latency = probe_socks5_upstream(
            cfg.upstream_host,
            cfg.upstream_port,
            has_auth=bool(cfg.upstream_username and cfg.upstream_password),
            timeout=1.0,
        )
        changed = False
        with self._stats_lock:
            changed = ready != self._upstream_ready
            self._upstream_ready = ready
            self._upstream_latency_ms = latency
        if changed and self._external_on_upstream_change is not None:
            try:
                self._external_on_upstream_change(ready, latency)
            except Exception:
                pass
        return ready, latency

    def start_upstream_probe(self) -> None:
        if self._probe_thread and self._probe_thread.is_alive():
            return
        self._probe_stop.clear()
        self.probe_upstream_now()

        def _loop() -> None:
            while not self._probe_stop.wait(2.0):
                self.probe_upstream_now()

        self._probe_thread = threading.Thread(
            target=_loop, name="smarttun-upstream-probe", daemon=True
        )
        self._probe_thread.start()

    def stop_upstream_probe(self) -> None:
        self._probe_stop.set()
        if self._probe_thread and self._probe_thread.is_alive():
            self._probe_thread.join(timeout=2.0)
            self._probe_thread = None

    def get_stats(self) -> InterceptStats:
        cfg = self.config_manager.config
        with self._stats_lock:
            snap = self._stats.model_copy()
            upstream_ready = self._upstream_ready
            upstream_latency = self._upstream_latency_ms
        snap.active_tcp_flows = self.nat_table.active_count()
        snap.is_admin = is_admin()
        snap.driver_ready = find_windivert_dll() is not None
        snap.upstream_ready = upstream_ready
        snap.upstream_latency_ms = upstream_latency

        if self._companion_standby and not snap.running:
            snap.effective_state = "companion_standby"
        elif not snap.running:
            snap.effective_state = "stopped"
        elif self._paused:
            snap.effective_state = "paused"
        elif snap.mode == "readonly_monitor":
            snap.effective_state = "readonly"
        elif not upstream_ready and not cfg.strict_kill_switch:
            snap.effective_state = "waiting_upstream"
        else:
            snap.effective_state = "active"
        return snap

    def get_per_app_status(self) -> dict[str, AppLiveStatus]:
        """返回每个软件当前的实时接管活跃状态（绿点/灰点依据）。"""
        now = time.time()
        active_by_rule = self.nat_table.active_count_by_rule()
        result: dict[str, AppLiveStatus] = {}
        with self._stats_lock:
            all_keys = set(self._app_live.keys()) | set(active_by_rule.keys()) | set(
                self.config_manager.config.rules.keys()
            )
            for key in all_keys:
                base = self._app_live.get(key)
                flows = active_by_rule.get(key, 0)
                if base is None:
                    result[key] = AppLiveStatus(
                        exe_name=key,
                        active=flows > 0,
                        active_flows=flows,
                    )
                else:
                    is_active = flows > 0 or (base.last_seen > 0 and (now - base.last_seen) < 45.0)
                    result[key] = base.model_copy(
                        update={"active": is_active, "active_flows": flows}
                    )
        return result

    def get_recent_flows(self, limit: int = 80) -> list[FlowEvent]:
        with self._stats_lock:
            items = list(self._recent_flows)
        return items[-limit:]

    @property
    def paused(self) -> bool:
        return self._paused

    def set_paused(self, paused: bool) -> None:
        self._paused = paused

    def reload_config(self) -> None:
        cfg = self.config_manager.config
        self._rules_version += 1
        self._has_active_intercept_rules = any(
            r.policy in (AppPolicy.SMART_PROXY, AppPolicy.FORCE_PROXY)
            for r in cfg.rules.values()
        )
        self._cached_exclusions = cfg.normalized_exclusions()
        self.tracker.clear_rule_cache()
        self.analyzer.update_proxy_endpoint(cfg.upstream_host, cfg.upstream_port)
        self.analyzer.excluded_processes = self._cached_exclusions
        if self._tcp_relay is not None:
            self._tcp_relay.upstream.host = cfg.upstream_host
            self._tcp_relay.upstream.port = cfg.upstream_port
            self._tcp_relay.upstream.force_proxy_port = cfg.force_proxy_upstream_port
            self._tcp_relay.upstream.username = cfg.upstream_username
            self._tcp_relay.upstream.password = cfg.upstream_password
            self._tcp_relay.upstream.remote_dns_server = cfg.remote_dns_server
            self._tcp_relay.upstream.remote_dns_port = cfg.remote_dns_port

    def start(self, *, readonly_only: bool = False) -> InterceptStats:
        """启动引擎：具备管理员+驱动时开启完整单进程接管，否则优雅降级为只读观测模式。"""
        if self._stats.running:
            return self.get_stats()

        self._stop_event.clear()
        self._companion_standby = False
        self.start_upstream_probe()
        dll_path = find_windivert_dll()
        can_intercept = (not readonly_only) and is_admin() and (dll_path is not None)

        if can_intercept and dll_path is not None:
            try:
                self._start_full_intercept(str(dll_path))
                with self._stats_lock:
                    self._stats.running = True
                    self._stats.mode = "intercept"
                    self._stats.last_error = None
                return self.get_stats()
            except Exception as exc:
                self.stop()
                with self._stats_lock:
                    self._stats.last_error = f"WinDivert 启动失败，已降级只读模式：{exc}"

        # 优雅降级：启动非管理员 psutil 只读观测
        self._collector = PsutilPollingCollector(
            tracker=self.tracker,
            on_observation=self.analyzer.ingest,
            poll_interval=0.35,
        )
        self._collector.start()
        with self._stats_lock:
            self._stats.running = True
            self._stats.mode = "readonly_monitor"
            if not is_admin() and not self._stats.last_error:
                self._stats.last_error = "当前为普通权限，已进入只读观测模式；以管理员运行即可启用单进程接管。"
            elif dll_path is None and not self._stats.last_error:
                self._stats.last_error = "尚未下载 WinDivert 驱动，请运行 `smarttun setup-driver`。"
        return self.get_stats()

    def _start_full_intercept(self, dll_path: str) -> None:
        cfg = self.config_manager.config
        self._wd = WinDivertDLL(dll_path)

        # 1. 启动后台 asyncio 线程承载 TCP / DNS / UDP 异步中继
        ready_ev = threading.Event()
        loop_err: list[Exception] = []
        upstream = UpstreamConfig(
            host=cfg.upstream_host,
            port=cfg.upstream_port,
            force_proxy_port=cfg.force_proxy_upstream_port,
            username=cfg.upstream_username,
            password=cfg.upstream_password,
            remote_dns_server=cfg.remote_dns_server,
            remote_dns_port=cfg.remote_dns_port,
        )

        def _loop_runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            try:
                self._tcp_relay = AsyncTcpRelay(
                    nat_table=self.nat_table,
                    dns_cache=self.dns_cache,
                    upstream=upstream,
                    bind_host="0.0.0.0",
                    bind_port=cfg.local_tcp_relay_port,
                    on_flow=self._emit_flow,
                    on_bytes=self._add_bytes,
                    on_app_bytes=self._add_app_bytes,
                )
                self._dns_proxy = AsyncDnsProxy(
                    dns_cache=self.dns_cache,
                    upstream=upstream,
                    inject_inbound=self._inject_inbound_packet,
                    on_flow=self._emit_flow,
                )
                self._udp_relay = AsyncUdpRelay(
                    upstream=upstream,
                    inject_inbound=self._inject_inbound_packet,
                    on_flow=self._emit_flow,
                )
                loop.run_until_complete(self._tcp_relay.start())
            except Exception as exc:
                loop_err.append(exc)
                ready_ev.set()
                return
            ready_ev.set()
            loop.run_forever()
            try:
                loop.run_until_complete(self._tcp_relay.stop())
                loop.run_until_complete(self._udp_relay.stop_all())
            except Exception:
                pass
            loop.close()

        self._loop_thread = threading.Thread(
            target=_loop_runner, name="smarttun-relay-loop", daemon=True
        )
        self._loop_thread.start()
        ready_ev.wait(timeout=5.0)
        if loop_err:
            raise loop_err[0]

        # 2. 启动 WinDivert SOCKET 层事件采集器（与拦截器共享 ProcessTracker）
        self._collector = WinDivertSocketCollector(
            tracker=self.tracker,
            on_observation=self.analyzer.ingest,
            dll_path=dll_path,
        )
        self._collector.start()

        # 3. 打开 WinDivert NETWORK 层拦截出站 IPv4 TCP/UDP
        self._net_handle = self._wd.open(
            NETWORK_FILTER_EXPR,
            layer=WINDIVERT_LAYER_NETWORK,
            priority=0,
            flags=0,
        )
        self._net_thread = threading.Thread(
            target=self._network_pump_loop, name="smarttun-windivert-net", daemon=True
        )
        self._net_thread.start()

    def stop(self, *, keep_probe: bool = False) -> None:
        self._stop_event.set()
        if not keep_probe:
            self.stop_upstream_probe()
        if self._collector is not None:
            try:
                self._collector.stop()
            except Exception:
                pass
            self._collector = None

        if self._wd is not None and self._net_handle is not None:
            try:
                self._wd.shutdown(self._net_handle)
                self._wd.close(self._net_handle)
            except Exception:
                pass
            self._net_handle = None

        if self._net_thread and self._net_thread.is_alive():
            self._net_thread.join(timeout=2.0)
            self._net_thread = None

        if self._loop is not None:
            try:
                self._loop.call_soon_threadsafe(self._loop.stop)
            except Exception:
                pass
        if self._loop_thread and self._loop_thread.is_alive():
            self._loop_thread.join(timeout=2.0)
            self._loop_thread = None
        self._loop = None

        with self._stats_lock:
            self._stats.running = False
            self._stats.mode = "stopped"

    def _inject_inbound_packet(self, packet: bytearray, if_idx: int, sub_if_idx: int) -> None:
        """将构造好的入站响应包（DNS 回包 / UDP 代理回包）安全注入协议栈。"""
        if self._wd is None or self._net_handle is None:
            return
        addr = WINDIVERT_ADDRESS()
        addr.Layer = WINDIVERT_LAYER_NETWORK
        addr.Outbound = 0
        addr.Union.Network.IfIdx = if_idx
        addr.Union.Network.SubIfIdx = sub_if_idx
        self._wd.calc_checksums(packet, addr)
        with self._net_send_lock:
            if self._net_handle is not None:
                self._wd.send_packet(self._net_handle, packet, addr)

    def _send_with_checksums(
        self,
        packet: bytearray,
        addr: WINDIVERT_ADDRESS,
        *,
        recalc: bool = False,
    ) -> None:
        if self._wd is None or self._net_handle is None:
            return
        if recalc:
            self._wd.calc_checksums(packet, addr)
        with self._net_send_lock:
            if self._net_handle is not None:
                self._wd.send_packet(self._net_handle, packet, addr)

    def _network_pump_loop(self) -> None:
        assert self._wd is not None and self._net_handle is not None
        buf = ctypes.create_string_buffer(WINDIVERT_MTU_MAX)
        last_prune = time.time()

        while not self._stop_event.is_set():
            item = self._wd.recv_packet(self._net_handle, buf)
            if item is None:
                if self._stop_event.is_set():
                    break
                continue

            packet, addr = item
            now = time.time()
            if now - last_prune > 30.0:
                self.nat_table.prune_expired()
                self.tracker.prune_stale()
                last_prune = now

            if self._paused:
                self._send_with_checksums(packet, addr, recalc=False)
                continue

            self._process_outbound_packet(packet, addr)

    def _process_outbound_packet(self, packet: bytearray, addr: WINDIVERT_ADDRESS) -> None:
        parsed = parse_ipv4_transport(packet)
        if parsed is None:
            self._send_with_checksums(packet, addr, recalc=False)
            return

        relay_port = self._tcp_relay.actual_port if self._tcp_relay else 17891

        # 路径 A：本地 AsyncTcpRelay 发出的回包 -> 反射回目标进程
        if parsed.protocol == PROTO_TCP and parsed.src_port == relay_port:
            entry = self.nat_table.get(parsed.dst_port)
            if entry is not None:
                rewrite_tcp_reflection_to_app(
                    packet,
                    parsed.ihl,
                    entry.orig_dst_ip,
                    entry.orig_dst_port,
                    entry.app_local_ip,
                    entry.app_local_port,
                )
                addr.Outbound = 0
                self._send_with_checksums(packet, addr, recalc=True)
                return
            self._send_with_checksums(packet, addr, recalc=False)
            return

        # 若当前没有任何启用的接管规则，直接微秒级原样放行，不查 PID 表
        if not self._has_active_intercept_rules:
            self._send_with_checksums(packet, addr, recalc=False)
            return

        # 智能等待防断网：当 v2rayN (10808) 尚未上线且未开启严苛 Kill-Switch 时，
        # 自动暂挂拦截让包正常放行，等 v2rayN 一上线立刻 2 秒内无缝热切生效
        cfg = self.config_manager.config
        if not self._upstream_ready and not cfg.strict_kill_switch:
            self._send_with_checksums(packet, addr, recalc=False)
            return

        # 私网/局域网目标永远直连放行（不破坏本地 IPC、校园网网关、局域网设备）
        if self.geoip.is_private_or_special(parsed.dst_ip):
            self._send_with_checksums(packet, addr, recalc=False)
            return

        proto_str = "TCP" if parsed.protocol == PROTO_TCP else "UDP"
        pid = self.tracker.lookup_pid_by_local_port(proto_str, parsed.src_port)
        if pid is None:
            self._send_with_checksums(packet, addr, recalc=False)
            return

        rule, proc_name = self.tracker.match_rule(
            pid=pid,
            rules=cfg.rules,
            excluded_names=self._cached_exclusions,
            rules_version=self._rules_version,
        )
        if rule is None or rule.policy == AppPolicy.DIRECT_BYPASS:
            self._send_with_checksums(packet, addr, recalc=False)
            return

        if_idx = int(addr.Union.Network.IfIdx)
        sub_if_idx = int(addr.Union.Network.SubIfIdx)

        # 路径 B：被接管进程的 UDP 流量（DNS 53 / QUIC 443 / 可选 UDP Associate）
        if parsed.protocol == PROTO_UDP:
            payload = bytes(packet[parsed.payload_offset :])
            if parsed.dst_port == 53 and self._loop is not None and self._dns_proxy is not None:
                with self._stats_lock:
                    self._stats.total_dns_intercepted += 1
                asyncio.run_coroutine_threadsafe(
                    self._dns_proxy.handle_dns_query(
                        orig_dns_ip=parsed.dst_ip,
                        orig_dns_port=parsed.dst_port,
                        app_local_ip=parsed.src_ip,
                        app_src_port=parsed.src_port,
                        wire_query=payload,
                        if_idx=if_idx,
                        sub_if_idx=sub_if_idx,
                        pid=pid,
                        exe_name=rule.exe_name,
                        policy=rule.policy,
                    ),
                    self._loop,
                )
                # 原明文 DNS 出站包丢弃，由 AsyncDnsProxy 经代理查完后注入响应
                return

            if parsed.dst_port == 443 and rule.drop_quic_udp443:
                with self._stats_lock:
                    self._stats.total_quic_dropped += 1
                self._emit_flow(
                    FlowEvent(
                        timestamp=time.time(),
                        action="quic_drop",
                        exe_name=rule.exe_name,
                        pid=pid,
                        target=f"{parsed.dst_ip}:443",
                        policy=rule.policy.value,
                    )
                )
                return

            if rule.enable_udp_proxy and self._loop is not None and self._udp_relay is not None:
                with self._stats_lock:
                    self._stats.total_udp_relayed += 1
                asyncio.run_coroutine_threadsafe(
                    self._udp_relay.handle_outbound_udp(
                        app_local_ip=parsed.src_ip,
                        app_src_port=parsed.src_port,
                        orig_dst_ip=parsed.dst_ip,
                        orig_dst_port=parsed.dst_port,
                        payload=payload,
                        if_idx=if_idx,
                        sub_if_idx=sub_if_idx,
                        pid=pid,
                        exe_name=rule.exe_name,
                        policy=rule.policy,
                    ),
                    self._loop,
                )
                return

            # 未开启通用 UDP 转发时放行其他 UDP
            self._send_with_checksums(packet, addr, recalc=False)
            return

        # 路径 C：被接管进程的 TCP 流量
        if rule.policy == AppPolicy.SMART_PROXY and rule.only_overseas_ip:
            region, country = self.geoip.classify(parsed.dst_ip)
            if region == "CN":
                self._emit_flow(
                    FlowEvent(
                        timestamp=time.time(),
                        action="direct_skip",
                        exe_name=proc_name,
                        pid=pid,
                        target=f"{parsed.dst_ip}:{parsed.dst_port}",
                        country_code=country,
                        policy=rule.policy.value,
                    )
                )
                self._send_with_checksums(packet, addr, recalc=False)
                return

        # 仅对新建 TCP 连接（SYN）开始透明接管；对于加入规则前早已建立好的存量老连接（非 SYN 且不在 NatTable），
        # 原样放行，绝不能强行把半途 ACK/PSH 拐进未握手的中继器导致卡死或 RST 风暴！
        is_new_syn = bool(parsed.tcp_flags & 0x02) and not bool(parsed.tcp_flags & 0x10)
        existing = self.nat_table.get(parsed.src_port)
        if is_new_syn:
            self.nat_table.put(
                NatEntry(
                    app_local_ip=parsed.src_ip,
                    app_local_port=parsed.src_port,
                    orig_dst_ip=parsed.dst_ip,
                    orig_dst_port=parsed.dst_port,
                    pid=pid,
                    exe_name=proc_name,
                    rule_exe_name=rule.exe_name,
                    policy=rule.policy,
                    if_idx=if_idx,
                    sub_if_idx=sub_if_idx,
                )
            )
            with self._stats_lock:
                self._stats.total_tcp_redirected += 1
        elif existing is None:
            self._send_with_checksums(packet, addr, recalc=False)
            return

        rewrite_tcp_reflection_to_local(packet, parsed.ihl, relay_port)
        addr.Outbound = 0
        self._send_with_checksums(packet, addr, recalc=True)
