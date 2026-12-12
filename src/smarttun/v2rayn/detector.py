"""v2rayN 自动探测与配置解析器（只读、零侵入）。

为什么不直接修改 v2rayN 的内部配置？
因为 v2rayN 会在切换节点或重启时覆写自己的 `binConfigs/config.json`。
SmartTun 采取零侵入伴侣模式：只读 `guiConfigs/guiNConfig.json` 来自动获取：
1. 本地混合代理监听端口（通常是 `127.0.0.1:10808`）及是否启用 UDP；
2. 当前是否开启了全局 TUN 模式（若开启则提醒关闭，以免和单进程接管重叠）；
3. 离线 GeoIP 数据库 `bin/Country.mmdb` 路径（直接复用，无需重复下载）。
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path

import psutil

from smarttun.models import V2RayNStatus

COMMON_V2RAYN_HINTS: tuple[str, ...] = (
    r"E:\v2rayN-windows-64",
    r"D:\v2rayN-windows-64",
    r"C:\v2rayN-windows-64",
    r"D:\v2rayN",
    r"C:\v2rayN",
    r"E:\v2rayN",
)


def _resolve_install_dir(candidate: Path) -> Path | None:
    """兼容解压后多套一层目录的情况（例如 `E:\\v2rayN-windows-64\\v2rayN-windows-64`）。"""
    if not candidate.exists() or not candidate.is_dir():
        return None
    if (candidate / "guiConfigs" / "guiNConfig.json").exists() or (
        candidate / "v2rayN.exe"
    ).exists():
        return candidate
    nested = candidate / candidate.name
    if nested.is_dir() and (
        (nested / "guiConfigs" / "guiNConfig.json").exists() or (nested / "v2rayN.exe").exists()
    ):
        return nested
    # 再向下浅扫 1 层子目录（处理自定义外层目录名）
    try:
        for child in candidate.iterdir():
            if child.is_dir() and (
                (child / "guiConfigs" / "guiNConfig.json").exists()
                or (child / "v2rayN.exe").exists()
            ):
                return child
    except OSError:
        return None
    return None


def _detect_running_processes() -> tuple[bool, bool, Path | None]:
    """扫描当前运行中的 v2rayN 与常见代理核心进程。"""
    v2rayn_running = False
    core_running = False
    detected_dir: Path | None = None

    core_names = {"xray.exe", "sing-box.exe", "v2ray.exe", "mihomo.exe"}
    for proc in psutil.process_iter(attrs=["name", "exe"]):
        try:
            name = (proc.info.get("name") or "").lower()
            exe = proc.info.get("exe")
            if name == "v2rayn.exe":
                v2rayn_running = True
                if exe:
                    detected_dir = Path(exe).parent
            elif name in core_names:
                core_running = True
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    return v2rayn_running, core_running, detected_dir


def _iter_candidate_dirs(
    preferred_dir: str | Path | None,
    running_dir: Path | None,
    extra_hints: Iterable[str | Path] = (),
) -> list[Path]:
    candidates: list[Path] = []
    if preferred_dir:
        candidates.append(Path(preferred_dir))
    if running_dir:
        candidates.append(running_dir)
    for hint in extra_hints:
        candidates.append(Path(hint))
    for hint in COMMON_V2RAYN_HINTS:
        candidates.append(Path(hint))
    return candidates


def detect_v2rayn(
    preferred_dir: str | Path | None = None,
    *,
    scan_processes: bool = True,
    extra_hints: Iterable[str | Path] = (),
) -> V2RayNStatus:
    """自动探测本机 v2rayN 安装目录、代理端口、TUN/系统代理开关和离线 GeoIP 库。"""
    v2rayn_running = False
    core_running = False
    running_dir: Path | None = None

    if scan_processes:
        v2rayn_running, core_running, running_dir = _detect_running_processes()

    install_dir: Path | None = None
    for cand in _iter_candidate_dirs(preferred_dir, running_dir, extra_hints):
        resolved = _resolve_install_dir(cand)
        if resolved is not None:
            install_dir = resolved
            break

    status = V2RayNStatus(
        v2rayn_running=v2rayn_running,
        core_running=core_running,
    )

    if install_dir is None:
        status.warnings.append(
            "未自动找到 v2rayN 目录，已回退到通用本地代理模式（默认 127.0.0.1:10808）；"
            "你可在配置中手动指定 v2rayN 目录或任意本地 SOCKS5 代理端口。"
        )
        return status

    status.found = True
    status.install_dir = str(install_dir)

    mmdb = install_dir / "bin" / "Country.mmdb"
    if mmdb.exists():
        status.geoip_mmdb_path = str(mmdb)

    cfg_path = install_dir / "guiConfigs" / "guiNConfig.json"
    if not cfg_path.exists():
        status.warnings.append(f"已找到 v2rayN 目录，但未找到配置文件：{cfg_path}")
        return status

    status.config_path = str(cfg_path)
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        status.warnings.append(f"解析 v2rayN guiNConfig.json 失败：{exc}")
        return status

    # 1. 解析本地 Inbound 端口（优先取 socks / mixed 类型）
    inbounds = data.get("Inbound") or []
    if isinstance(inbounds, list) and inbounds:
        selected = inbounds[0]
        for item in inbounds:
            proto = str(item.get("Protocol", "")).lower()
            if proto in ("socks", "mixed"):
                selected = item
                break
        if isinstance(selected, dict):
            port = selected.get("LocalPort")
            if isinstance(port, int) and 1 <= port <= 65535:
                status.proxy_port = port
            status.udp_enabled = bool(selected.get("UdpEnabled", True))

    # 2. 解析系统代理开关（v2rayN 中 SysProxyType == 1 表示强制设置系统代理，3 表示 PAC）
    sys_proxy = data.get("SystemProxyItem") or {}
    if isinstance(sys_proxy, dict):
        sys_type = sys_proxy.get("SysProxyType", 0)
        status.sys_proxy_enabled = sys_type in (1, 3)

    # 3. 解析 TUN 模式开关
    tun_item = data.get("TunModeItem") or {}
    if isinstance(tun_item, dict):
        status.tun_enabled = bool(tun_item.get("EnableTun", False))

    # 4. 解析路由域名策略
    routing_item = data.get("RoutingBasicItem") or {}
    if isinstance(routing_item, dict):
        status.domain_strategy = routing_item.get("DomainStrategy")

    # 5. 生成友好的协作告警
    if status.tun_enabled:
        status.warnings.append(
            "检测到 v2rayN 当前开启了全局 TUN 模式！启用 SmartTun 单进程精准接管前，"
            "建议先在 v2rayN 关闭 TUN 并保持“自动配置系统代理”，避免重复接管。"
        )
    if not status.sys_proxy_enabled:
        status.warnings.append(
            "v2rayN 当前未开启系统代理：建议开启“自动配置系统代理”，让听话的软件走普通代理，"
            "不听话的软件交给 SmartTun 单独接管。"
        )
    if scan_processes and not status.v2rayn_running and not status.core_running:
        status.warnings.append("未检测到运行中的 v2rayN / 代理核心进程，请先启动 v2rayN。")

    return status
