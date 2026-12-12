"""核心数据契约（Pydantic v2 模型）。

借鉴 REA 的“证据模型（Evidence Model）”设计：
无论是 CLI、后台分析器、WinDivert 拦截器还是 Web 控制面板，
所有判断结论都必须附带可验证的真实连接证据（IP、端口、国家码、PID、协议）。
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field


class AppPolicy(StrEnum):
    """单个软件的三档流量处理策略。"""

    SMART_PROXY = "smart_proxy"
    """智能接管：局域网直连，公网流量带真实域名（DNS/SNI）交由 v2rayN 复用分流规则（可选仅拦海外 IP）。"""

    FORCE_PROXY = "force_proxy"
    """强制全走代理：局域网直连，所有公网 TCP 与 DNS 全部强制经代理转发，专治严苛地区检测。"""

    DIRECT_BYPASS = "direct_bypass"
    """直连加速 / 忽略：彻底不进拦截转发器，零额外开销，且不再弹窗推荐。"""


class AppRule(BaseModel):
    """单个软件的持久化接管规则。"""

    exe_name: str = Field(..., description="规范化小写的进程名，例如 antigravity.exe")
    exe_path: str | None = Field(default=None, description="可选的可执行文件完整路径")
    policy: AppPolicy = Field(default=AppPolicy.SMART_PROXY)
    only_overseas_ip: bool = Field(
        default=False,
        description="仅在 smart_proxy 下生效：开启后在驱动层直接放行 CN IP，只拦截非 CN 公网 IP",
    )
    drop_quic_udp443: bool = Field(
        default=True,
        description="拦截目标进程发往外网的 UDP 443 (QUIC)，迫使其平滑降级为 TCP 443",
    )
    enable_udp_proxy: bool = Field(
        default=False,
        description="是否对非 DNS/QUIC 的其他外网 UDP 开启 SOCKS5 UDP Associate 转发",
    )
    include_children: bool = Field(
        default=True,
        description="是否自动覆盖该主进程拉起的所有子进程（Electron / 启动器强烈建议开启）",
    )
    note: str = Field(default="", description="备注信息")


class SocketObservation(BaseModel):
    """采集器捕获到的单条网络连接事件。"""

    timestamp: float
    pid: int
    process_name: str
    exe_path: str | None = None
    root_process_name: str
    protocol: Literal["TCP", "UDP"]
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    status: str = ""
    event_type: Literal["connect", "bind", "snapshot", "anomaly"] = "snapshot"


class EvidenceItem(BaseModel):
    """单条可追溯的诊断证据。"""

    kind: Literal[
        "direct_overseas_tcp",
        "direct_overseas_udp",
        "quic_udp443",
        "dns_leak",
        "proxy_used",
        "direct_cn",
        "connect_anomaly",
    ]
    summary: str
    remote_ip: str
    remote_port: int
    country_code: str | None = None
    protocol: Literal["TCP", "UDP"]
    pid: int
    process_name: str
    timestamp: float


class AppIdentity(BaseModel):
    """零成本本地算法识别出的软件真实身份、厂商与图标来源。"""

    exe_name: str
    display_name: str
    vendor: str = ""
    vendor_key: str = ""
    category: Literal[
        "app",
        "driver_service",
        "system_store",
        "creative_dev",
        "game_platform",
        "background_service",
    ] = "app"
    category_label_zh: str = ""
    category_label_en: str = ""
    summary_zh: str = ""
    summary_en: str = ""
    exe_path: str | None = None
    icon_source_path: str | None = None
    icon_index: int = 0
    source: str = "heuristic"
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)


class DiagnosisReport(BaseModel):
    """针对单个软件（含其子进程树）的结构化体检报告。"""

    exe_name: str
    exe_path: str | None = None
    identity: AppIdentity | None = None
    verdict: Literal["needs_intercept", "proxy_ok", "domestic_direct_ok", "inconclusive"]
    recommended_policy: AppPolicy
    confidence: float = Field(ge=0.0, le=1.0)
    score: int = Field(ge=0)
    total_connections: int = 0
    proxy_connections: int = 0
    overseas_direct_tcp: int = 0
    overseas_direct_udp: int = 0
    cn_direct_connections: int = 0
    quic_attempts: int = 0
    dns_leaks: int = 0
    evidences: list[EvidenceItem] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    updated_at: float = 0.0


class V2RayNNodeInfo(BaseModel):
    """从 v2rayN 只读提取的当前激活节点展示信息（绝不含服务器地址、端口、UUID、密码或订阅 URL）。"""

    available: bool = False
    remarks: str = ""
    protocol: str = ""
    region_code: str = ""
    region_flag: str = ""
    region_zh: str = ""
    region_en: str = ""
    delay_ms: int | None = None
    live_delay_ms: int | None = None
    speed_mbps: float | None = None
    subscription_name: str = ""
    routing_name: str = ""
    remaining_traffic: str = ""
    reset_info: str = ""
    expire_date: str = ""
    today_bytes: int = 0
    total_bytes: int = 0


class V2RayNStatus(BaseModel):
    """自动探测到的 v2rayN 环境状态。"""

    found: bool = False
    install_dir: str | None = None
    config_path: str | None = None
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 10808
    udp_enabled: bool = True
    sys_proxy_enabled: bool = False
    tun_enabled: bool = False
    domain_strategy: str | None = None
    geoip_mmdb_path: str | None = None
    v2rayn_running: bool = False
    core_running: bool = False
    active_node: V2RayNNodeInfo | None = None
    warnings: list[str] = Field(default_factory=list)


class AppLiveStatus(BaseModel):
    """单个软件的实时接管生效状态（用于在软件列表亮起柔和绿点与摘要）。"""

    exe_name: str
    active: bool = False
    active_flows: int = 0
    total_connections: int = 0
    bytes_transferred: int = 0
    last_domain: str | None = None
    last_target: str | None = None
    last_seen: float = 0.0


class InterceptStats(BaseModel):
    """WinDivert 实时接管统计信息。"""

    running: bool = False
    mode: Literal["intercept", "readonly_monitor", "stopped"] = "stopped"
    effective_state: Literal[
        "active",
        "waiting_upstream",
        "companion_standby",
        "readonly",
        "paused",
        "stopped",
    ] = "stopped"
    is_admin: bool = False
    driver_ready: bool = False
    upstream_ready: bool = False
    upstream_latency_ms: float | None = None
    active_tcp_flows: int = 0
    total_tcp_redirected: int = 0
    total_dns_intercepted: int = 0
    total_quic_dropped: int = 0
    total_udp_relayed: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0
    last_error: str | None = None


class FlowEvent(BaseModel):
    """用于 Web 控制面板实时流展示的单条接管记录。"""

    timestamp: float
    action: Literal["tcp_proxy", "dns_proxy", "quic_drop", "udp_proxy", "direct_skip"]
    exe_name: str
    pid: int
    target: str
    domain: str | None = None
    country_code: str | None = None
    policy: str
