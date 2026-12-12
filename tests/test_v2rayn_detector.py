"""M1 测试：v2rayN 自动探测与 guiNConfig.json 解析。"""

from __future__ import annotations

import json
from pathlib import Path

from smarttun.v2rayn.detector import detect_v2rayn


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
