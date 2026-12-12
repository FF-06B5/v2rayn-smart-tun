"""离线 GeoIP 分类器（复用 v2rayN 自带的 Country.mmdb）。

核心作用：防止误判！
一个国内软件（如微信、QQ、B站）不走系统代理直接连中国大陆 IP（CN）完全正常，
只有“绕过系统代理直接连向海外公网 IP”才是有价值的绕过代理证据。
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Literal

try:
    import maxminddb
except ImportError:  # pragma: no cover
    maxminddb = None  # type: ignore[assignment]

IpRegion = Literal["PRIVATE", "CN", "OVERSEAS", "UNKNOWN"]


class GeoIPClassifier:
    """线程安全的离线 IP 归属分类器。"""

    def __init__(self, mmdb_path: str | Path | None = None) -> None:
        self.mmdb_path: Path | None = Path(mmdb_path) if mmdb_path else None
        self._reader = None
        if self.mmdb_path and self.mmdb_path.exists() and maxminddb is not None:
            try:
                self._reader = maxminddb.open_database(str(self.mmdb_path))
            except Exception:
                self._reader = None

    @property
    def has_database(self) -> bool:
        return self._reader is not None

    def close(self) -> None:
        if self._reader is not None:
            try:
                self._reader.close()
            except Exception:
                pass
            self._reader = None

    @staticmethod
    def is_private_or_special(ip_str: str) -> bool:
        """判断是否为回环、局域网私网、链路本地、多播或未指定地址。"""
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return True
        return bool(
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_unspecified
            or ip.is_reserved
        )

    def lookup_country(self, ip_str: str) -> str | None:
        """返回两位 ISO 国家码（如 'CN' / 'US' / 'SG'），私网返回 'PRIVATE'。"""
        if self.is_private_or_special(ip_str):
            return "PRIVATE"
        if self._reader is None:
            return None
        try:
            record = self._reader.get(ip_str)
        except Exception:
            return None
        if not isinstance(record, dict):
            return None
        # 兼容 MaxMind GeoLite2 与 Clash/v2rayN Country.mmdb 字段布局
        for key in ("country", "registered_country"):
            section = record.get(key)
            if isinstance(section, dict):
                iso = section.get("iso_code")
                if isinstance(iso, str) and iso:
                    return iso.upper()
        # 部分精简 mmdb 可能直接顶层放 iso_code
        iso = record.get("iso_code")
        if isinstance(iso, str) and iso:
            return iso.upper()
        return None

    def classify(self, ip_str: str) -> tuple[IpRegion, str | None]:
        """将 IP 归类为 PRIVATE / CN / OVERSEAS / UNKNOWN，并返回国家码。"""
        if self.is_private_or_special(ip_str):
            return "PRIVATE", "PRIVATE"
        country = self.lookup_country(ip_str)
        if country is None:
            return "UNKNOWN", None
        if country == "CN":
            return "CN", "CN"
        if country in ("PRIVATE", "LAN"):
            return "PRIVATE", "PRIVATE"
        return "OVERSEAS", country
