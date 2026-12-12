"""本地软件身份识别与厂商图标引擎单元测试（零网络、零 AI API）。"""

from __future__ import annotations

from smarttun.app_identity import (
    AppIdentityResolver,
    _normalize_image_path,
    _parse_display_icon,
    match_vendor_profile,
)
from smarttun.icons import _render_vendor_brand_png, get_exe_icon_png


def test_vendor_matching_identifies_common_background_services() -> None:
    nv = match_vendor_profile(exe_name="nvcontainer.exe")
    assert nv is not None and nv.key == "nvidia"

    intel = match_vendor_profile(exe_name="dsaservice.exe")
    assert intel is not None and intel.key == "intel"

    xbox = match_vendor_profile(
        exe_name="gamingservices.exe",
        company="Microsoft Corporation",
        product="Microsoft Gaming Install Services",
    )
    assert xbox is not None and xbox.key == "xbox"

    adobe = match_vendor_profile(exe_name="ccxprocess.exe")
    assert adobe is not None and adobe.key == "adobe"

    steam = match_vendor_profile(exe_name="steamwebhelper.exe")
    assert steam is not None and steam.key == "steam"

    # 未知随机进程名不误归类到任何大厂
    assert match_vendor_profile(exe_name="mycustomtool123.exe") is None


def test_offline_resolver_categorizes_and_gives_actionable_hints() -> None:
    resolver = AppIdentityResolver(enable_windows_registry=False)

    nv = resolver.resolve("nvcontainer.exe")
    assert nv.vendor == "NVIDIA"
    assert nv.vendor_key == "nvidia"
    assert nv.category == "driver_service"
    assert "直连忽略" in nv.summary_zh
    assert "NVIDIA" in nv.display_name

    dsa = resolver.resolve("dsaservice.exe")
    assert dsa.vendor == "Intel"
    assert dsa.vendor_key == "intel"
    assert dsa.category == "driver_service"

    gs = resolver.resolve("gamingservices.exe")
    assert gs.vendor_key == "xbox"
    assert gs.category == "system_store"

    unknown = resolver.resolve("cool_client.exe")
    assert unknown.vendor == ""
    assert unknown.display_name == "Cool client"
    assert unknown.category == "app"


def test_image_path_and_display_icon_reject_unc_and_parse_quotes() -> None:
    assert (
        _normalize_image_path(r'"C:\Program Files\NVIDIA Corporation\NvContainer\nvcontainer.exe" -s NvContainer')
        == r"C:\Program Files\NVIDIA Corporation\NvContainer\nvcontainer.exe"
    )
    # 安全防御：拒绝 UNC 网络路径，防止 SMB NTLM 凭据泄漏
    assert _normalize_image_path(r"\\evil.server\share\foo.exe") is None
    assert _parse_display_icon(r"\\evil.server\share\icon.ico,0") == (None, 0)


def test_vendor_brand_emblems_render_valid_pngs() -> None:
    for vendor in ("nvidia", "intel", "xbox", "microsoft", "amd", "adobe", "steam", "razer"):
        png = _render_vendor_brand_png(vendor, size=32)
        assert png is not None
        assert png.startswith(b"\x89PNG")
        assert len(png) > 200

    # 无真实路径时按 vendor_key 返回厂商徽标，而非纯首字母
    nv_icon = get_exe_icon_png("nvcontainer.exe", None, vendor_key="nvidia")
    plain_icon = get_exe_icon_png("nvcontainer.exe", None, vendor_key="")
    assert nv_icon.startswith(b"\x89PNG")
    assert nv_icon != plain_icon
