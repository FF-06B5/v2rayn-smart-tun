"""M1 测试：离线 GeoIP 分类、父子进程树规则继承与零成本绕过代理评分引擎。"""

from __future__ import annotations

import time

from smarttun.analyzer.geoip import GeoIPClassifier, IpRegion
from smarttun.analyzer.process_tracker import ProcessMeta, ProcessTracker
from smarttun.analyzer.scorer import BypassAnalyzer
from smarttun.models import AppPolicy, AppRule, SocketObservation


class FakeGeoIP(GeoIPClassifier):
    """不依赖外部 mmdb 文件的确定性测试替身。"""

    def __init__(self, table: dict[str, str]) -> None:
        super().__init__(mmdb_path=None)
        self._table = table

    def classify(self, ip_str: str) -> tuple[IpRegion, str | None]:
        if self.is_private_or_special(ip_str):
            return "PRIVATE", "PRIVATE"
        cc = self._table.get(ip_str)
        if cc is None:
            return "OVERSEAS", "US"
        if cc == "CN":
            return "CN", "CN"
        return "OVERSEAS", cc


def _obs(
    *,
    root: str,
    proc: str | None = None,
    proto: str = "TCP",
    remote_ip: str,
    remote_port: int = 443,
    status: str = "ESTABLISHED",
    event_type: str = "connect",
    pid: int = 2000,
) -> SocketObservation:
    return SocketObservation(
        timestamp=time.time(),
        pid=pid,
        process_name=proc or root,
        root_process_name=root,
        protocol=proto,  # type: ignore[arg-type]
        local_ip="192.168.1.10",
        local_port=54000,
        remote_ip=remote_ip,
        remote_port=remote_port,
        status=status,
        event_type=event_type,  # type: ignore[arg-type]
    )


def test_domestic_app_is_not_false_positive() -> None:
    geo = FakeGeoIP({"110.242.68.66": "CN", "183.2.172.185": "CN", "220.181.38.148": "CN"})
    recommended: list[str] = []
    analyzer = BypassAnalyzer(
        geoip=geo,
        proxy_port=10808,
        on_recommendation=lambda r: recommended.append(r.exe_name),
    )

    for ip in ("110.242.68.66", "183.2.172.185", "220.181.38.148"):
        analyzer.ingest(_obs(root="wechat.exe", remote_ip=ip))

    report = analyzer.get_report("wechat.exe")
    assert report is not None
    assert report.verdict == "domestic_direct_ok"
    assert report.recommended_policy == AppPolicy.DIRECT_BYPASS
    assert report.score == 0
    assert recommended == []


def test_proxy_compliant_app_reports_proxy_ok() -> None:
    geo = FakeGeoIP({})
    analyzer = BypassAnalyzer(geoip=geo, proxy_port=10808)

    for _ in range(3):
        analyzer.ingest(_obs(root="chrome.exe", remote_ip="127.0.0.1", remote_port=10808))

    report = analyzer.get_report("chrome.exe")
    assert report is not None
    assert report.verdict == "proxy_ok"
    assert report.proxy_connections == 3
    assert report.overseas_direct_tcp == 0


def test_overseas_bypassing_app_triggers_recommendation_with_evidence() -> None:
    geo = FakeGeoIP({"104.18.1.2": "US", "142.250.72.14": "US", "8.8.8.8": "US"})
    recommended: list[str] = []
    analyzer = BypassAnalyzer(
        geoip=geo,
        proxy_port=10808,
        on_recommendation=lambda r: recommended.append(r.exe_name),
    )

    # 模拟半听话 Electron 客户端：主进程走代理，子进程直连海外 TCP + QUIC UDP 443 + 外部 DNS
    analyzer.ingest(_obs(root="myapp.exe", proc="myapp.exe", remote_ip="127.0.0.1", remote_port=10808))
    analyzer.ingest(_obs(root="myapp.exe", proc="myapp-helper.exe", remote_ip="104.18.1.2", remote_port=443))
    analyzer.ingest(
        _obs(root="myapp.exe", proc="myapp-helper.exe", proto="UDP", remote_ip="142.250.72.14", remote_port=443)
    )
    analyzer.ingest(
        _obs(root="myapp.exe", proc="myapp-helper.exe", proto="UDP", remote_ip="8.8.8.8", remote_port=53)
    )

    report = analyzer.get_report("myapp.exe")
    assert report is not None
    assert report.verdict == "needs_intercept"
    assert report.recommended_policy == AppPolicy.FORCE_PROXY
    assert report.score >= 80
    assert report.overseas_direct_tcp == 1
    assert report.quic_attempts == 1
    assert report.dns_leaks == 1
    assert recommended == ["myapp.exe"]
    assert any(e.kind == "direct_overseas_tcp" for e in report.evidences)
    assert any(e.kind == "quic_udp443" for e in report.evidences)
    assert any(e.kind == "dns_leak" for e in report.evidences)


def test_process_tracker_inherits_parent_rule_and_respects_exclusions() -> None:
    tracker = ProcessTracker()
    now = time.time()
    tracker._proc_cache[100] = ProcessMeta(pid=100, name="explorer.exe", exe_path=None, ppid=4, fetched_at=now)
    tracker._proc_cache[200] = ProcessMeta(pid=200, name="discord.exe", exe_path=None, ppid=100, fetched_at=now)
    tracker._proc_cache[201] = ProcessMeta(pid=201, name="discord-helper.exe", exe_path=None, ppid=200, fetched_at=now)
    tracker._proc_cache[300] = ProcessMeta(pid=300, name="xray.exe", exe_path=None, ppid=100, fetched_at=now)

    rules = {
        "discord.exe": AppRule(exe_name="discord.exe", policy=AppPolicy.FORCE_PROXY, include_children=True),
        "xray.exe": AppRule(exe_name="xray.exe", policy=AppPolicy.FORCE_PROXY),
    }
    excluded = {"xray.exe", "v2rayn.exe"}

    # 子进程自动继承父进程规则
    rule, name = tracker.match_rule(201, rules, excluded)
    assert rule is not None
    assert rule.exe_name == "discord.exe"
    assert name == "discord-helper.exe"
    assert tracker.resolve_root_process_name(201) == "discord.exe"

    # 代理核心即使误配置规则也绝对被排除
    ex_rule, ex_name = tracker.match_rule(300, rules, excluded)
    assert ex_rule is None
    assert ex_name == "xray.exe"

    # 命中规则缓存后再更新 rules_version 会重新求值
    rules2 = {"discord.exe": AppRule(exe_name="discord.exe", policy=AppPolicy.DIRECT_BYPASS)}
    cached_rule, _ = tracker.match_rule(201, rules2, excluded, rules_version=0)
    assert cached_rule is not None and cached_rule.policy == AppPolicy.FORCE_PROXY
    updated_rule, _ = tracker.match_rule(201, rules2, excluded, rules_version=1)
    assert updated_rule is not None and updated_rule.policy == AppPolicy.DIRECT_BYPASS
