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
import re
import sqlite3
import time
from collections.abc import Iterable
from pathlib import Path

import httpx
import psutil

from smarttun.models import V2RayNNodeInfo, V2RayNStatus

_V2RAYN_PROTOCOLS: dict[int, str] = {
    1: "VMess",
    2: "Custom",
    3: "Shadowsocks",
    4: "SOCKS",
    5: "VLESS",
    6: "Trojan",
    7: "Hysteria2",
    8: "TUIC",
    9: "WireGuard",
    10: "HTTP",
    11: "AnyTLS",
}

# (code, flag, zh, en, keywords)
_REGION_CATALOG: tuple[tuple[str, str, str, str, tuple[str, ...]], ...] = (
    ("HK", "🇭🇰", "香港", "Hong Kong", ("🇭🇰", "香港", "hong kong", "hongkong", "hk")),
    ("JP", "🇯🇵", "日本", "Japan", ("🇯🇵", "日本", "东京", "大阪", "埼玉", "japan", "tokyo", "osaka", "jp")),
    ("US", "🇺🇸", "美国", "United States", ("🇺🇸", "美国", "洛杉矶", "圣何塞", "西雅图", "纽约", "芝加哥", "硅谷", "美西", "美东", "united states", "usa", "us")),
    ("SG", "🇸🇬", "新加坡", "Singapore", ("🇸🇬", "新加坡", "狮城", "singapore", "sg")),
    ("TW", "🇹🇼", "台湾", "Taiwan", ("🇹🇼", "台湾", "台北", "彰化", "taiwan", "taipei", "tw")),
    ("KR", "🇰🇷", "韩国", "South Korea", ("🇰🇷", "韩国", "首尔", "春川", "korea", "seoul", "kr")),
    ("GB", "🇬🇧", "英国", "United Kingdom", ("🇬🇧", "英国", "伦敦", "united kingdom", "britain", "london", "uk", "gb")),
    ("DE", "🇩🇪", "德国", "Germany", ("🇩🇪", "德国", "法兰克福", "germany", "frankfurt", "de")),
    ("CA", "🇨🇦", "加拿大", "Canada", ("🇨🇦", "加拿大", "多伦多", "温哥华", "canada", "ca")),
    ("AU", "🇦🇺", "澳大利亚", "Australia", ("🇦🇺", "澳大利亚", "澳洲", "悉尼", "墨尔本", "australia", "sydney", "au")),
    ("FR", "🇫🇷", "法国", "France", ("🇫🇷", "法国", "巴黎", "france", "paris", "fr")),
    ("NL", "🇳🇱", "荷兰", "Netherlands", ("🇳🇱", "荷兰", "阿姆斯特丹", "netherlands", "nl")),
    ("MY", "🇲🇾", "马来西亚", "Malaysia", ("🇲🇾", "马来西亚", "马来", "吉隆坡", "malaysia", "my")),
    ("RU", "🇷🇺", "俄罗斯", "Russia", ("🇷🇺", "俄罗斯", "莫斯科", "russia", "ru")),
    ("IN", "🇮🇳", "印度", "India", ("🇮🇳", "印度", "孟买", "india", "in")),
    ("TR", "🇹🇷", "土耳其", "Turkey", ("🇹🇷", "土耳其", "伊斯坦布尔", "turkey", "tr")),
    ("TH", "🇹🇭", "泰国", "Thailand", ("🇹🇭", "泰国", "曼谷", "thailand", "th")),
    ("VN", "🇻🇳", "越南", "Vietnam", ("🇻🇳", "越南", "胡志明", "vietnam", "vn")),
    ("PH", "🇵🇭", "菲律宾", "Philippines", ("🇵🇭", "菲律宾", "马尼拉", "philippines", "ph")),
    ("CH", "🇨🇭", "瑞士", "Switzerland", ("🇨🇭", "瑞士", "苏黎世", "switzerland", "ch")),
    ("IT", "🇮🇹", "意大利", "Italy", ("🇮🇹", "意大利", "米兰", "italy", "it")),
    ("ES", "🇪🇸", "西班牙", "Spain", ("🇪🇸", "西班牙", "马德里", "spain", "es")),
    ("BR", "🇧🇷", "巴西", "Brazil", ("🇧🇷", "巴西", "圣保罗", "brazil", "br")),
    ("AR", "🇦🇷", "阿根廷", "Argentina", ("🇦🇷", "阿根廷", "argentina", "ar")),
)

_LATENCY_TEST_URLS: tuple[str, ...] = (
    "http://www.gstatic.com/generate_204",
    "http://cp.cloudflare.com/generate_204",
)


def infer_region_from_text(text: str) -> tuple[str, str, str, str]:
    """根据节点名称（旗帜 Emoji 或中英文地名/地区码）零成本推断节点地区，返回 `(code, flag, zh, en)`。"""
    if not text:
        return "", "", "", ""
    low = text.lower()
    for code, flag, zh, en, keywords in _REGION_CATALOG:
        for kw in keywords:
            if len(kw) == 2 and kw.isascii():
                if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", low):
                    return code, flag, zh, en
            elif kw in text or kw in low:
                return code, flag, zh, en
    return "", "", "", ""


def parse_subscription_traffic_remarks(remarks_list: Iterable[str]) -> tuple[str, str, str]:
    """从同订阅组的状态备注节点（如 `剩余流量：160.23 GB`、`距离下次重置剩余：6 天`、`套餐到期：2027-06-18`）
    提取 `(remaining_traffic, reset_info, expire_date)`，并剥离任何链接避免冗余。
    """
    remaining = ""
    reset_info = ""
    expire_date = ""

    for raw in remarks_list:
        text = (raw or "").strip()
        if not text:
            continue
        # 剔除可能附带的宣传 URL
        text = re.sub(r"https?://\S+", "", text).strip()

        if not remaining:
            m = re.search(
                r"(?:剩余(?:流量)?|可用(?:流量)?|remain(?:ing)?(?:\s*traffic)?|traffic)\s*[:：]?\s*"
                r"(\d+(?:\.\d+)?\s*(?:TB|TiB|GB|GiB|MB|MiB|T|G|M)\b(?:\s*/\s*\d+(?:\.\d+)?\s*(?:TB|TiB|GB|GiB|MB|MiB|T|G|M)\b)?)",
                text,
                flags=re.IGNORECASE,
            )
            if m:
                remaining = re.sub(r"\s+", " ", m.group(1)).strip()

        if not reset_info:
            m_days = re.search(
                r"(?:重置(?:剩余)?|reset(?:\s+in)?)\s*[:：]?\s*(\d+\s*(?:天|日|days?|d))",
                text,
                flags=re.IGNORECASE,
            )
            if m_days:
                reset_info = re.sub(r"\s+", " ", m_days.group(1)).strip()

        if not expire_date:
            m_exp = re.search(
                r"(?:(?:套餐)?到期|过期(?:时间)?|expire(?:s|d)?(?:\s*date)?)\s*[:：]?\s*"
                r"(\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|长期有效|永久|unlimited|never)",
                text,
                flags=re.IGNORECASE,
            )
            if m_exp:
                expire_date = m_exp.group(1).strip()

    return remaining, reset_info, expire_date


def read_v2rayn_node_info(
    install_dir: Path,
    *,
    index_id: str | None = None,
    sub_index_id: str | None = None,
) -> V2RayNNodeInfo | None:
    """严格只读模式（SQLite `mode=ro`）读取 v2rayN 当前激活节点的展示信息。

    安全红线：SQL 白名单仅查询展示字段（`Remarks`/`ConfigType`/`Subid`/`Delay`/`Speed`/流量统计），
    绝不读取节点服务器地址、端口、UUID、密码、密钥或订阅 URL。
    """
    db_path = install_dir / "guiConfigs" / "guiNDB.db"
    if not db_path.exists():
        return None

    active_id = (index_id or "").strip()
    if not active_id:
        cfg_path = install_dir / "guiConfigs" / "guiNConfig.json"
        if cfg_path.exists():
            try:
                cfg_data = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
                active_id = str(cfg_data.get("IndexId") or "").strip()
                if not sub_index_id:
                    sub_index_id = str(cfg_data.get("SubIndexId") or "").strip()
            except Exception:
                return None

    if not active_id:
        return None

    uri = f"file:{db_path.as_posix()}?mode=ro"
    con: sqlite3.Connection | None = None
    try:
        con = sqlite3.connect(uri, uri=True, timeout=1.0)
        con.row_factory = sqlite3.Row

        profile = con.execute(
            "SELECT ConfigType, Remarks, Subid FROM ProfileItem WHERE IndexId = ? LIMIT 1",
            (active_id,),
        ).fetchone()
        if profile is None:
            return None

        remarks = str(profile["Remarks"] or "").strip()
        cfg_type = int(profile["ConfigType"] or 0)
        protocol = _V2RAYN_PROTOCOLS.get(cfg_type, "")
        sub_id = str(profile["Subid"] or sub_index_id or "").strip()

        delay_ms: int | None = None
        speed_mbps: float | None = None
        ip_info_text = ""
        try:
            ex = con.execute(
                "SELECT Delay, Speed, IpInfo FROM ProfileExItem WHERE IndexId = ? LIMIT 1",
                (active_id,),
            ).fetchone()
            if ex is not None:
                raw_delay = ex["Delay"]
                if isinstance(raw_delay, (int, float)) and int(raw_delay) > 0:
                    delay_ms = int(raw_delay)
                raw_speed = ex["Speed"]
                if isinstance(raw_speed, (int, float)) and float(raw_speed) > 0:
                    speed_mbps = round(float(raw_speed), 2)
                if ex["IpInfo"]:
                    ip_info_text = str(ex["IpInfo"])
        except sqlite3.Error:
            pass

        today_bytes = 0
        total_bytes = 0
        try:
            stat = con.execute(
                "SELECT TodayUp, TodayDown, TotalUp, TotalDown FROM ServerStatItem WHERE IndexId = ? LIMIT 1",
                (active_id,),
            ).fetchone()
            if stat is not None:
                today_bytes = max(0, int(stat["TodayUp"] or 0) + int(stat["TodayDown"] or 0))
                total_bytes = max(0, int(stat["TotalUp"] or 0) + int(stat["TotalDown"] or 0))
        except sqlite3.Error:
            pass

        routing_name = ""
        try:
            rt = con.execute(
                "SELECT Remarks FROM RoutingItem WHERE IsActive = 1 LIMIT 1"
            ).fetchone()
            if rt is not None and rt["Remarks"]:
                routing_name = str(rt["Remarks"]).strip()
        except sqlite3.Error:
            pass

        sub_name = ""
        remaining = ""
        reset_info = ""
        expire_date = ""
        if sub_id:
            try:
                sub = con.execute(
                    "SELECT Remarks, Memo FROM SubItem WHERE Id = ? LIMIT 1",
                    (sub_id,),
                ).fetchone()
                if sub is not None:
                    sub_name = str(sub["Remarks"] or "").strip()
                    memo = str(sub["Memo"] or "").strip()
                else:
                    memo = ""
                peer_rows = con.execute(
                    "SELECT Remarks FROM ProfileItem WHERE Subid = ? LIMIT 200",
                    (sub_id,),
                ).fetchall()
                candidate_texts = [str(r["Remarks"] or "") for r in peer_rows]
                if memo:
                    candidate_texts.insert(0, memo)
                remaining, reset_info, expire_date = parse_subscription_traffic_remarks(
                    candidate_texts
                )
            except sqlite3.Error:
                pass

        region_code, region_flag, region_zh, region_en = infer_region_from_text(
            f"{remarks} {ip_info_text}"
        )

        return V2RayNNodeInfo(
            available=True,
            remarks=remarks,
            protocol=protocol,
            region_code=region_code,
            region_flag=region_flag,
            region_zh=region_zh,
            region_en=region_en,
            delay_ms=delay_ms,
            speed_mbps=speed_mbps,
            subscription_name=sub_name,
            routing_name=routing_name,
            remaining_traffic=remaining,
            reset_info=reset_info,
            expire_date=expire_date,
            today_bytes=today_bytes,
            total_bytes=total_bytes,
        )
    except Exception:
        return None
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass


def test_proxy_node_latency(
    proxy_host: str,
    proxy_port: int,
    *,
    timeout: float = 5.0,
) -> int | None:
    """通过当前本地代理端口发起 0 字节 204 连通性测速，返回真实端到端节点延迟（ms）或 None。"""
    proxy_url = f"http://{proxy_host}:{proxy_port}"
    try:
        with httpx.Client(
            proxy=proxy_url,
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ) as client:
            for url in _LATENCY_TEST_URLS:
                try:
                    t0 = time.perf_counter()
                    resp = client.get(url)
                    if resp.status_code in (200, 204):
                        return max(1, int(round((time.perf_counter() - t0) * 1000.0)))
                except Exception:
                    continue
    except Exception:
        return None
    return None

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

    # 4.5 只读解析当前激活节点的名称、地区、延迟与订阅剩余流量（零密钥访问）
    status.active_node = read_v2rayn_node_info(
        install_dir,
        index_id=str(data.get("IndexId") or ""),
        sub_index_id=str(data.get("SubIndexId") or ""),
    )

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
