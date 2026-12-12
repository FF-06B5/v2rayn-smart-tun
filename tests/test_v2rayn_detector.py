"""M1 测试：v2rayN 自动探测与 guiNConfig.json 解析。"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from smarttun.v2rayn.detector import (
    detect_v2rayn,
    infer_region_from_text,
    parse_subscription_traffic_remarks,
    read_v2rayn_node_info,
)


def _write_fake_v2rayn(root: Path, *, port: int = 10808, tun: bool = True, sys_proxy: int = 1) -> None:
    (root / "guiConfigs").mkdir(parents=True, exist_ok=True)
    (root / "bin").mkdir(parents=True, exist_ok=True)
    (root / "v2rayN.exe").write_bytes(b"MZ")
    (root / "bin" / "Country.mmdb").write_bytes(b"fake-mmdb")
    cfg = {
        "TunModeItem": {"EnableTun": tun, "AutoRoute": True, "StrictRoute": True},
        "SystemProxyItem": {"SysProxyType": sys_proxy},
        "RoutingBasicItem": {"DomainStrategy": "AsIs"},
        "Inbound": [
            {"LocalPort": port, "Protocol": "socks", "UdpEnabled": True},
        ],
    }
    (root / "guiConfigs" / "guiNConfig.json").write_text(json.dumps(cfg), encoding="utf-8")


def test_detect_nested_v2rayn_directory(tmp_path: Path) -> None:
    outer = tmp_path / "v2rayN-windows-64"
    inner = outer / "v2rayN-windows-64"
    _write_fake_v2rayn(inner, port=10809, tun=True, sys_proxy=1)

    status = detect_v2rayn(preferred_dir=outer, scan_processes=False)
    assert status.found is True
    assert Path(status.install_dir or "") == inner
    assert status.proxy_port == 10809
    assert status.udp_enabled is True
    assert status.sys_proxy_enabled is True
    assert status.tun_enabled is True
    assert status.geoip_mmdb_path == str(inner / "bin" / "Country.mmdb")
    assert any("TUN" in w for w in status.warnings)


def test_detect_v2rayn_clean_mode_no_tun_warning(tmp_path: Path) -> None:
    _write_fake_v2rayn(tmp_path, port=10808, tun=False, sys_proxy=1)

    status = detect_v2rayn(preferred_dir=tmp_path, scan_processes=False)
    assert status.found is True
    assert status.tun_enabled is False
    assert status.warnings == []


def test_detect_v2rayn_fallback_when_missing(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("smarttun.v2rayn.detector.COMMON_V2RAYN_HINTS", ())
    status = detect_v2rayn(preferred_dir=tmp_path / "nonexistent", scan_processes=False)
    assert status.found is False
    assert status.proxy_port == 10808
    assert len(status.warnings) == 1


def test_region_and_subscription_traffic_parsers() -> None:
    assert infer_region_from_text("🇯🇵日本 03 | 1X | 推荐") == ("JP", "🇯🇵", "日本", "Japan")
    assert infer_region_from_text("US-LosAngeles-01") == ("US", "🇺🇸", "美国", "United States")
    assert infer_region_from_text("香港 IPLC 专线") == ("HK", "🇭🇰", "香港", "Hong Kong")

    rem, reset, exp = parse_subscription_traffic_remarks(
        [
            "剩余流量：160.23 GB",
            "距离下次重置剩余：6 天",
            "套餐到期：2027-06-18 https://promo.example",
        ]
    )
    assert rem == "160.23 GB"
    assert reset == "6 天"
    assert exp == "2027-06-18"


def test_read_v2rayn_node_info_readonly_sqlite(tmp_path: Path) -> None:
    _write_fake_v2rayn(tmp_path, port=10808, tun=False, sys_proxy=1)
    cfg_path = tmp_path / "guiConfigs" / "guiNConfig.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["IndexId"] = "node-1"
    cfg["SubIndexId"] = "sub-1"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

    db_path = tmp_path / "guiConfigs" / "guiNDB.db"
    con = sqlite3.connect(db_path)
    con.execute("CREATE TABLE ProfileItem (IndexId TEXT, ConfigType INT, Remarks TEXT, Subid TEXT, Password TEXT, Address TEXT)")
    con.execute("CREATE TABLE ProfileExItem (IndexId TEXT, Delay INT, Speed REAL, IpInfo TEXT)")
    con.execute("CREATE TABLE ServerStatItem (IndexId TEXT, TodayUp INT, TodayDown INT, TotalUp INT, TotalDown INT)")
    con.execute("CREATE TABLE SubItem (Id TEXT, Remarks TEXT, Memo TEXT, Url TEXT)")
    con.execute("CREATE TABLE RoutingItem (Remarks TEXT, IsActive INT)")

    con.execute("INSERT INTO ProfileItem VALUES ('node-1', 5, '🇯🇵日本 03 | 1X', 'sub-1', 'SECRET-PASS', '1.2.3.4')")
    con.execute("INSERT INTO ProfileItem VALUES ('info-1', 5, '剩余流量：160.23 GB', 'sub-1', '', '')")
    con.execute("INSERT INTO ProfileItem VALUES ('info-2', 5, '距离下次重置剩余：6 天', 'sub-1', '', '')")
    con.execute("INSERT INTO ProfileItem VALUES ('info-3', 5, '套餐到期：2027-06-18', 'sub-1', '', '')")
    con.execute("INSERT INTO ProfileExItem VALUES ('node-1', 110, 12.5, NULL)")
    con.execute("INSERT INTO ServerStatItem VALUES ('node-1', 1024, 2048, 4096, 8192)")
    con.execute("INSERT INTO SubItem VALUES ('sub-1', 'MyAirport', '', 'https://secret.sub.example/token')")
    con.execute("INSERT INTO RoutingItem VALUES ('V4-绕过大陆(Whitelist)', 1)")
    con.commit()
    con.close()

    info = read_v2rayn_node_info(tmp_path)
    assert info is not None
    assert info.available is True
    assert info.protocol == "VLESS"
    assert info.region_code == "JP"
    assert info.region_zh == "日本"
    assert info.delay_ms == 110
    assert info.remaining_traffic == "160.23 GB"
    assert info.reset_info == "6 天"
    assert info.expire_date == "2027-06-18"
    assert info.routing_name == "V4-绕过大陆(Whitelist)"
    assert info.today_bytes == 3072
    assert info.total_bytes == 12288

    # 确认序列化输出绝不包含任何节点密钥、服务器地址或订阅链接
    dumped = info.model_dump_json()
    assert "SECRET-PASS" not in dumped
    assert "secret.sub.example" not in dumped
    assert "1.2.3.4" not in dumped
