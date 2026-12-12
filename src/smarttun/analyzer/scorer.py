"""零成本“软件需不需要接管？”确定性评分与证据生成器。

设计思想（借鉴 REA 证据模型，零大模型 API 费用）：
1. 每收到一条连接观测 `SocketObservation`，结合离线 `GeoIPClassifier` 与代理端口判定它是：
   - 正常走了本地代理（`127.0.0.1:10808`）→ `proxy_used`
   - 国内直连（中国大陆 IP `CN`）→ `direct_cn`（绝不误报成需要接管！）
   - 绕过代理直连海外 TCP → `direct_overseas_tcp`（核心强证据）
   - 绕过代理直连海外 UDP 443 (QUIC) → `quic_udp443`（常见代理漏网元凶）
   - 绕过代理直连其他海外 UDP → `direct_overseas_udp`
   - 直连外网 53 端口做明文 DNS → `dns_leak`
   - 海外直连卡在 `SYN_SENT` 等异常 → `connect_anomaly`
2. 综合按软件根进程名聚合打分，当分数达到阈值时输出可读原因与结构化证据报告。
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from smarttun.analyzer.geoip import GeoIPClassifier
from smarttun.config import DEFAULT_EXCLUDED_PROCESSES
from smarttun.models import AppPolicy, DiagnosisReport, EvidenceItem, SocketObservation

RecommendationCallback = Callable[[DiagnosisReport], None]


@dataclass
class _AppAccumulator:
    exe_name: str
    exe_path: str | None = None
    total_connections: int = 0
    proxy_connections: int = 0
    cn_direct_connections: int = 0
    overseas_tcp_targets: set[tuple[str, int]] = field(default_factory=set)
    overseas_udp_targets: set[tuple[str, int]] = field(default_factory=set)
    quic_targets: set[tuple[str, int]] = field(default_factory=set)
    dns_leak_targets: set[str] = field(default_factory=set)
    anomaly_targets: set[tuple[str, int]] = field(default_factory=set)
    evidences: list[EvidenceItem] = field(default_factory=list)
    updated_at: float = 0.0
    recommended_notified: bool = False

    def add_evidence(self, item: EvidenceItem, max_items: int = 40) -> None:
        self.evidences.append(item)
        if len(self.evidences) > max_items:
            self.evidences = self.evidences[-max_items:]


class BypassAnalyzer:
    """线程安全的代理绕过分析引擎。"""

    def __init__(
        self,
        geoip: GeoIPClassifier,
        *,
        proxy_host: str = "127.0.0.1",
        proxy_port: int = 10808,
        recommend_threshold: int = 60,
        excluded_processes: set[str] | None = None,
        managed_processes: Callable[[], set[str]] | None = None,
        on_recommendation: RecommendationCallback | None = None,
    ) -> None:
        self.geoip = geoip
        self.proxy_host = proxy_host
        self.proxy_port = proxy_port
        self.recommend_threshold = recommend_threshold
        self.excluded_processes = (
            set(excluded_processes) if excluded_processes is not None else set(DEFAULT_EXCLUDED_PROCESSES)
        )
        self._managed_processes = managed_processes
        self._on_recommendation = on_recommendation
        self._lock = threading.RLock()
        self._apps: dict[str, _AppAccumulator] = {}

    def update_proxy_endpoint(self, host: str, port: int) -> None:
        with self._lock:
            self.proxy_host = host
            self.proxy_port = port

    def ingest(self, obs: SocketObservation) -> DiagnosisReport | None:
        """摄入一条实时连接观测并更新该软件的证据状态。"""
        root_key = obs.root_process_name.lower()
        proc_key = obs.process_name.lower()
        if root_key in self.excluded_processes or proc_key in self.excluded_processes:
            return None

        notify_report: DiagnosisReport | None = None
        with self._lock:
            acc = self._apps.get(root_key)
            if acc is None:
                acc = _AppAccumulator(exe_name=root_key, exe_path=obs.exe_path)
                self._apps[root_key] = acc
            if obs.exe_path and not acc.exe_path:
                acc.exe_path = obs.exe_path
            acc.updated_at = obs.timestamp
            acc.total_connections += 1

            # 1. 判断是否正常走了本地代理端口
            is_local_proxy = (
                obs.remote_ip in ("127.0.0.1", "::1", self.proxy_host)
                and obs.remote_port == self.proxy_port
            )
            if is_local_proxy:
                acc.proxy_connections += 1
                acc.add_evidence(
                    EvidenceItem(
                        kind="proxy_used",
                        summary=f"遵循系统代理，连接本地代理 {obs.remote_ip}:{obs.remote_port}",
                        remote_ip=obs.remote_ip,
                        remote_port=obs.remote_port,
                        country_code="PRIVATE",
                        protocol=obs.protocol,
                        pid=obs.pid,
                        process_name=obs.process_name,
                        timestamp=obs.timestamp,
                    )
                )
                return self._build_report(acc)

            # 2. 对非本地代理连接进行离线 GeoIP 判定
            region, country = self.geoip.classify(obs.remote_ip)
            if region == "PRIVATE":
                # 普通本机/局域网通信（例如本地 IPC、路由器、局域网共享），不计入绕过证据
                return self._build_report(acc)

            # 3. 检查外网 DNS 泄漏（UDP 53 直连非私网 DNS）
            if obs.protocol == "UDP" and obs.remote_port == 53:
                acc.dns_leak_targets.add(obs.remote_ip)
                acc.add_evidence(
                    EvidenceItem(
                        kind="dns_leak",
                        summary=f"进程 {obs.process_name} 直接向外部 DNS {obs.remote_ip}:53 发起查询",
                        remote_ip=obs.remote_ip,
                        remote_port=53,
                        country_code=country,
                        protocol="UDP",
                        pid=obs.pid,
                        process_name=obs.process_name,
                        timestamp=obs.timestamp,
                    )
                )
                report = self._build_report(acc)
            elif region == "CN":
                # 国内直连流量：正常现象，记作正样本用于防止误报
                acc.cn_direct_connections += 1
                acc.add_evidence(
                    EvidenceItem(
                        kind="direct_cn",
                        summary=f"直连中国大陆 IP {obs.remote_ip}:{obs.remote_port}",
                        remote_ip=obs.remote_ip,
                        remote_port=obs.remote_port,
                        country_code="CN",
                        protocol=obs.protocol,
                        pid=obs.pid,
                        process_name=obs.process_name,
                        timestamp=obs.timestamp,
                    )
                )
                report = self._build_report(acc)
            else:
                # 海外（或无 mmdb 时的公网未知）直连：重点收集代理绕过证据
                country_label = country or "OVERSEAS"
                target = (obs.remote_ip, obs.remote_port)
                if obs.event_type == "anomaly" or obs.status == "SYN_SENT":
                    acc.anomaly_targets.add(target)
                    acc.add_evidence(
                        EvidenceItem(
                            kind="connect_anomaly",
                            summary=(
                                f"直连海外 [{country_label}] {obs.remote_ip}:{obs.remote_port} "
                                f"出现握手滞留/超时 ({obs.status or 'anomaly'})"
                            ),
                            remote_ip=obs.remote_ip,
                            remote_port=obs.remote_port,
                            country_code=country,
                            protocol=obs.protocol,
                            pid=obs.pid,
                            process_name=obs.process_name,
                            timestamp=obs.timestamp,
                        )
                    )
                if obs.protocol == "TCP":
                    acc.overseas_tcp_targets.add(target)
                    acc.add_evidence(
                        EvidenceItem(
                            kind="direct_overseas_tcp",
                            summary=(
                                f"绕过系统代理，由 {obs.process_name} 直连海外 [{country_label}] "
                                f"TCP {obs.remote_ip}:{obs.remote_port}"
                            ),
                            remote_ip=obs.remote_ip,
                            remote_port=obs.remote_port,
                            country_code=country,
                            protocol="TCP",
                            pid=obs.pid,
                            process_name=obs.process_name,
                            timestamp=obs.timestamp,
                        )
                    )
                elif obs.remote_port == 443:
                    acc.quic_targets.add(target)
                    acc.add_evidence(
                        EvidenceItem(
                            kind="quic_udp443",
                            summary=(
                                f"绕过 HTTP 系统代理，向海外 [{country_label}] "
                                f"{obs.remote_ip}:443 发起 UDP/QUIC 流量"
                            ),
                            remote_ip=obs.remote_ip,
                            remote_port=443,
                            country_code=country,
                            protocol="UDP",
                            pid=obs.pid,
                            process_name=obs.process_name,
                            timestamp=obs.timestamp,
                        )
                    )
                else:
                    acc.overseas_udp_targets.add(target)
                    acc.add_evidence(
                        EvidenceItem(
                            kind="direct_overseas_udp",
                            summary=(
                                f"绕过系统代理，向海外 [{country_label}] 发起 UDP "
                                f"{obs.remote_ip}:{obs.remote_port}"
                            ),
                            remote_ip=obs.remote_ip,
                            remote_port=obs.remote_port,
                            country_code=country,
                            protocol="UDP",
                            pid=obs.pid,
                            process_name=obs.process_name,
                            timestamp=obs.timestamp,
                        )
                    )
                report = self._build_report(acc)

            # 检查是否首次达到推荐阈值且尚未被用户管理
            if (
                report.verdict == "needs_intercept"
                and not acc.recommended_notified
                and self._on_recommendation is not None
            ):
                managed = self._managed_processes() if self._managed_processes else set()
                if root_key not in managed:
                    acc.recommended_notified = True
                    notify_report = report

        if notify_report is not None and self._on_recommendation is not None:
            self._on_recommendation(notify_report)
        return report

    def _build_report(self, acc: _AppAccumulator) -> DiagnosisReport:
        score = 0
        reasons: list[str] = []

        n_overseas_tcp = len(acc.overseas_tcp_targets)
        n_overseas_udp = len(acc.overseas_udp_targets)
        n_quic = len(acc.quic_targets)
        n_dns = len(acc.dns_leak_targets)
        n_anomaly = len(acc.anomaly_targets)

        if n_overseas_tcp > 0:
            # 1 个海外目标 +45，2 个及以上逐步封顶至 +85（避免单次偶发统计ping就超高分）
            pts = min(85, 45 + (n_overseas_tcp - 1) * 20)
            score += pts
            reasons.append(f"绕过本地代理({self.proxy_port})，直连了 {n_overseas_tcp} 个海外 TCP 目标")

        if n_quic > 0:
            pts = min(50, 35 + (n_quic - 1) * 10)
            score += pts
            reasons.append(f"发起了 {n_quic} 条海外 UDP 443 (QUIC) 连接，普通系统代理无法接管")

        if n_overseas_udp > 0:
            pts = min(40, 25 + (n_overseas_udp - 1) * 10)
            score += pts
            reasons.append(f"发起了 {n_overseas_udp} 条其他海外 UDP 连接")

        if acc.proxy_connections > 0 and (n_overseas_tcp > 0 or n_quic > 0):
            # 典型的 Electron / 混合客户端特征：主界面走代理，子模块/底层库偷偷直连
            score += 30
            reasons.append("检测到“半遵循系统代理”特征：部分流量走本地代理，但子模块仍在直连海外")

        if n_anomaly > 0:
            score += 30
            reasons.append(f"有 {n_anomaly} 个海外直连目标出现握手超时/连接异常")

        if n_dns > 0:
            score += 15
            reasons.append(f"直接向 {n_dns} 个外部 DNS 服务器发送了明文 UDP 53 查询")

        # 轻微防误判折扣：如果 90% 以上都是国内直连且只有 1 个偶发海外遥测连接、无异常
        if (
            acc.cn_direct_connections >= 8
            and n_overseas_tcp <= 1
            and n_quic == 0
            and n_anomaly == 0
            and acc.proxy_connections == 0
        ):
            score = max(0, score - 25)
            reasons.append("该软件绝大多数流量为国内直连，仅偶发少量海外连接（已降权防误报）")

        score = min(100, score)

        if score >= self.recommend_threshold:
            verdict = "needs_intercept"
            # 如果有连接异常、DNS 泄漏或海外 UDP，推荐 force_proxy，否则推荐 smart_proxy
            if n_anomaly > 0 or n_dns > 0:
                recommended = AppPolicy.FORCE_PROXY
            else:
                recommended = AppPolicy.SMART_PROXY
            confidence = round(min(0.99, 0.55 + (score - self.recommend_threshold) / 90.0), 2)
        elif acc.proxy_connections > 0 and n_overseas_tcp == 0 and n_quic == 0 and n_overseas_udp == 0:
            verdict = "proxy_ok"
            recommended = AppPolicy.DIRECT_BYPASS
            confidence = 0.92
            reasons = [f"该软件的 {acc.proxy_connections} 条外网连接均正常走本地代理，无需额外接管"]
        elif acc.cn_direct_connections > 0 and n_overseas_tcp == 0 and n_quic == 0 and n_overseas_udp == 0:
            verdict = "domestic_direct_ok"
            recommended = AppPolicy.DIRECT_BYPASS
            confidence = 0.90
            reasons = [f"观测到 {acc.cn_direct_connections} 条中国大陆直连流量，无海外绕过，适合直连加速"]
        else:
            verdict = "inconclusive"
            recommended = AppPolicy.DIRECT_BYPASS
            confidence = 0.40
            if not reasons:
                reasons = ["暂未捕获到足够的公网外联样本"]

        return DiagnosisReport(
            exe_name=acc.exe_name,
            exe_path=acc.exe_path,
            verdict=verdict,
            recommended_policy=recommended,
            confidence=confidence,
            score=score,
            total_connections=acc.total_connections,
            proxy_connections=acc.proxy_connections,
            overseas_direct_tcp=n_overseas_tcp,
            overseas_direct_udp=n_overseas_udp,
            cn_direct_connections=acc.cn_direct_connections,
            quic_attempts=n_quic,
            dns_leaks=n_dns,
            evidences=list(acc.evidences[-20:]),
            reasons=reasons,
            updated_at=acc.updated_at or time.time(),
        )

    def get_report(self, exe_name: str) -> DiagnosisReport | None:
        with self._lock:
            acc = self._apps.get(exe_name.lower())
            if acc is None:
                return None
            return self._build_report(acc)

    def list_reports(self, *, only_recommendations: bool = False) -> list[DiagnosisReport]:
        with self._lock:
            managed = self._managed_processes() if self._managed_processes else set()
            reports = [self._build_report(acc) for acc in self._apps.values()]
        if only_recommendations:
            reports = [
                r
                for r in reports
                if r.verdict == "needs_intercept" and r.exe_name.lower() not in managed
            ]
        reports.sort(key=lambda r: (r.score, r.updated_at), reverse=True)
        return reports

    def reset(self, exe_name: str | None = None) -> None:
        with self._lock:
            if exe_name is None:
                self._apps.clear()
            else:
                self._apps.pop(exe_name.lower(), None)
