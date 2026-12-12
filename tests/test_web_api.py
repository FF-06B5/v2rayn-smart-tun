"""M3 集成与安全回归测试：FastAPI 接口、会话令牌、DNS Rebinding/CSRF 防御与 CSP。"""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from smarttun.models import AppPolicy
from smarttun.runtime import SmartTunRuntime
from smarttun.web.server import create_app


@pytest.mark.asyncio
async def test_web_api_status_rules_and_controls(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.json"
    runtime = SmartTunRuntime(config_path=cfg_path, auto_detect_v2rayn=False)
    shown_called: list[bool] = []
    app = create_app(runtime, on_show_window=lambda: shown_called.append(True))
    token = app.state.session_token
    auth = {"X-SmartTun-Token": token}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:17890") as client:
        # 1. 首页注入会话令牌 + 安全响应头
        home = await client.get("/")
        assert home.status_code == 200
        assert "SmartTun — v2rayN 智能接管" in home.text
        assert token in home.text
        assert "__SMARTTUN_BOOT__" not in home.text
        assert "__SMARTTUN_THEME__" not in home.text
        assert 'data-theme="light"' in home.text
        assert token[:10] in home.text
        assert "script-src 'self'" in home.headers["content-security-policy"]
        assert home.headers["x-frame-options"] == "DENY"
        assert home.headers["x-content-type-options"] == "nosniff"
        assert home.headers["cross-origin-resource-policy"] == "same-origin"

        fav_png = await client.get("/favicon.png")
        assert fav_png.status_code == 200
        assert fav_png.content.startswith(b"\x89PNG")

        fav_ico = await client.get("/favicon.ico")
        assert fav_ico.status_code == 200
        assert len(fav_ico.content) > 1000

        app_icon = await client.get("/api/app-icon", params={"exe": "spotify.exe"})
        assert app_icon.status_code == 200
        assert app_icon.content.startswith(b"\x89PNG")

        # 安全校验：拒绝 UNC 网络路径与非 .exe 文件，安全回退为字母图标
        unc_icon = await client.get(
            "/api/app-icon",
            params={"exe": "evil.exe", "path": r"\\127.0.0.1\share\evil.exe"},
        )
        assert unc_icon.status_code == 200
        assert unc_icon.content.startswith(b"\x89PNG")

        # 无 Origin 的本机 CLI 唤醒接口放行
        show_resp = await client.post("/api/window/show")
        assert show_resp.status_code == 200
        assert show_resp.json()["shown"] is True
        assert shown_called == [True]

        status = (await client.get("/api/status", headers=auth)).json()
        assert status["rule_count"] == 0
        assert status["paused"] is False
        assert status["settings"]["ui_language"] == "zh"
        assert "per_app_status" in status

        i18n_js = await client.get("/static/i18n.js")
        assert i18n_js.status_code == 200
        assert "SMARTTUN_I18N" in i18n_js.text
        assert "companion_task_installed" in status
        assert status["stats"]["effective_state"] == "stopped"

        # 2. 新增 / 切换三档策略 / 持久化 / 删除
        create_resp = await client.post(
            "/api/rules",
            headers=auth,
            json={
                "exe_name": "Discord.EXE",
                "policy": AppPolicy.FORCE_PROXY.value,
                "drop_quic_udp443": True,
                "enable_udp_proxy": False,
                "include_children": True,
            },
        )
        assert create_resp.status_code == 200
        assert create_resp.json()["exe_name"] == "discord.exe"
        assert cfg_path.exists()

        rules = (await client.get("/api/rules", headers=auth)).json()
        assert len(rules) == 1
        assert rules[0]["policy"] == "force_proxy"
        assert rules[0]["identity"]["vendor_key"] == "discord"
        assert rules[0]["identity"]["display_name"]

        # 切换为直连加速
        await client.post(
            "/api/rules",
            headers=auth,
            json={"exe_name": "discord.exe", "policy": AppPolicy.DIRECT_BYPASS.value},
        )
        rules = (await client.get("/api/rules", headers=auth)).json()
        assert rules[0]["policy"] == "direct_bypass"

        # 3. 暂停 / 恢复 / 设置更新
        assert (await client.post("/api/control/pause", headers=auth)).json()["paused"] is True
        assert (await client.post("/api/control/resume", headers=auth)).json()["paused"] is False

        set_resp = await client.post(
            "/api/settings",
            headers=auth,
            json={
                "upstream_host": "127.0.0.1",
                "upstream_port": 10809,
                "auto_recommend_threshold": 55,
                "strict_kill_switch": True,
                "ui_language": "en",
                "ui_theme": "dark",
            },
        )
        assert set_resp.status_code == 200
        status2 = (await client.get("/api/status", headers=auth)).json()
        assert status2["settings"]["upstream_port"] == 10809
        assert status2["settings"]["auto_recommend_threshold"] == 55
        assert status2["settings"]["strict_kill_switch"] is True
        assert status2["settings"]["ui_language"] == "en"
        assert status2["settings"]["ui_theme"] == "dark"
        dark_home = await client.get("/")
        assert 'data-theme="dark"' in dark_home.text

        probe_resp = await client.post("/api/control/probe-upstream", headers=auth)
        assert probe_resp.status_code == 200
        assert "upstream_ready" in probe_resp.json()

        # 4. 删除规则
        del_resp = await client.delete("/api/rules/discord.exe", headers=auth)
        assert del_resp.status_code == 200
        assert (await client.get("/api/rules", headers=auth)).json() == []

    runtime.stop()


@pytest.mark.asyncio
async def test_security_guards_block_dns_rebinding_csrf_and_unauth(tmp_path: Path) -> None:
    runtime = SmartTunRuntime(config_path=tmp_path / "config.json", auto_detect_v2rayn=False)
    app = create_app(runtime)
    token = app.state.session_token
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:17890") as client:
        # 1. 未携带会话令牌调用 /api/* 必须被拒 (403)
        assert (await client.get("/api/status")).status_code == 403
        assert (await client.get("/api/v2rayn-node")).status_code == 403
        assert (await client.post("/api/control/test-node-latency")).status_code == 403
        assert (
            await client.post("/api/rules", json={"exe_name": "a.exe", "policy": "force_proxy"})
        ).status_code == 403

        # 2. 伪造外部 Host（DNS Rebinding）必须被拒 (403)
        assert (await client.get("/", headers={"Host": "evil.attacker.com"})).status_code == 403

        # 3. 外部 Origin（跨站 CSRF）即使带令牌也必须被拒 (403)
        assert (
            await client.post(
                "/api/control/pause",
                headers={"Origin": "https://evil.example", "X-SmartTun-Token": token},
            )
        ).status_code == 403
        assert (
            await client.post("/api/window/show", headers={"Origin": "https://evil.example"})
        ).status_code == 403

        # 4. 恶意路径穿越进程名必须被拒 (422 / 400)
        assert (await client.get("/api/app-icon", params={"exe": "..\\cmd.exe"})).status_code == 400
        bad_rule = await client.post(
            "/api/rules",
            headers={"X-SmartTun-Token": token},
            json={"exe_name": "..\\cmd.exe", "policy": "force_proxy"},
        )
        assert bad_rule.status_code == 422

        # 5. 非法主机名与 UNC 路径必须被拒 (422)
        bad_settings = await client.post(
            "/api/settings",
            headers={"X-SmartTun-Token": token},
            json={"upstream_host": "127.0.0.1; calc.exe"},
        )
        assert bad_settings.status_code == 422

        unc_v2dir = await client.post(
            "/api/settings",
            headers={"X-SmartTun-Token": token},
            json={"v2rayn_dir": r"\\attacker.local\share"},
        )
        assert unc_v2dir.status_code == 422

        # 6. 篡改 WinDivert.dll 时必须在加载前被 SHA-256 完整性校验拦截（防本地 DLL 劫持提权）
        from smarttun.interceptor.driver_setup import verify_windivert_integrity

        fake_dir = tmp_path / "wd"
        fake_dir.mkdir()
        fake_dll = fake_dir / "WinDivert.dll"
        fake_sys = fake_dir / "WinDivert64.sys"
        fake_dll.write_bytes(b"tampered-dll")
        fake_sys.write_bytes(b"tampered-sys")
        with pytest.raises(RuntimeError, match="SHA-256"):
            verify_windivert_integrity(fake_dll)

    # 7. 静态文件零内联 onclick/onchange 断言（配合 CSP 根除 DOM XSS）
    static_dir = Path("src/smarttun/web/static")
    for fname in ("index.html", "i18n.js", "app.js"):
        content = (static_dir / fname).read_text(encoding="utf-8")
        assert "onclick=" not in content
        assert "onchange=" not in content

    runtime.stop()


@pytest.mark.asyncio
async def test_setup_driver_endpoint_requires_token_and_passes_proxy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime = SmartTunRuntime(config_path=tmp_path / "config.json", auto_detect_v2rayn=False)
    app = create_app(runtime)
    token = app.state.session_token
    captured: dict[str, object] = {}

    def _fake_download(*, proxy_url: str | None = None) -> tuple[Path, str]:
        captured["proxy_url"] = proxy_url
        fake_dll = tmp_path / "WinDivert.dll"
        fake_dll.write_bytes(b"ok")
        return fake_dll, "0" * 64

    monkeypatch.setattr("smarttun.web.server.download_and_install_windivert", _fake_download)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:17890") as client:
        # 未携带会话令牌必须被 403 拒绝
        assert (await client.post("/api/control/setup-driver")).status_code == 403

        # 携带令牌应调用驱动下载并透传本地代理地址作为回退通道
        resp = await client.post("/api/control/setup-driver", headers={"X-SmartTun-Token": token})
        assert resp.status_code == 200
        body = resp.json()
        assert body["ok"] is True
        assert body["dll_path"].endswith("WinDivert.dll")
        assert captured["proxy_url"] == f"http://{runtime.config_manager.config.upstream_host}:{runtime.config_manager.config.upstream_port}"

    runtime.stop()


@pytest.mark.asyncio
async def test_restart_endpoint_requires_token_and_triggers_relaunch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime = SmartTunRuntime(config_path=tmp_path / "config.json", auto_detect_v2rayn=False)
    shutdown_called: list[bool] = []
    app = create_app(runtime, on_shutdown=lambda: shutdown_called.append(True))
    token = app.state.session_token
    launched: list[tuple[Path, bool]] = []

    def _fake_relaunch(project_root: Path, *, companion: bool = False) -> bool:
        launched.append((project_root, companion))
        return True

    monkeypatch.setattr("smarttun.web.server.relaunch_current_app", _fake_relaunch)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:17890") as client:
        assert (await client.post("/api/control/restart")).status_code == 403
        resp = await client.post("/api/control/restart", headers={"X-SmartTun-Token": token})
        assert resp.status_code == 200
        assert resp.json() == {"restarting": True}
        assert len(launched) == 1
        assert launched[0][1] is False

    runtime.stop()


@pytest.mark.asyncio
async def test_v2rayn_node_endpoint_and_silent_task_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """验证 /api/v2rayn-node 轻量轮询不会触发 schtasks 子进程，且注册表查询与隐藏子进程标志生效。"""
    from smarttun import launcher

    # 1. /api/v2rayn-node 绝不调用 is_companion_task_installed / subprocess.run
    def _forbid_subprocess(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("定时轮询或注册表命中时绝不应创建子进程弹窗！")

    monkeypatch.setattr("smarttun.launcher.subprocess.run", _forbid_subprocess)
    monkeypatch.setattr("smarttun.launcher._check_companion_task_via_registry", lambda: False)
    launcher._invalidate_companion_task_cache()

    assert launcher.is_companion_task_installed(use_cache=False) is False
    # 缓存命中同样零子进程
    assert launcher.is_companion_task_installed(use_cache=True) is False

    runtime = SmartTunRuntime(config_path=tmp_path / "config.json", auto_detect_v2rayn=False)
    app = create_app(runtime)
    token = app.state.session_token
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:17890") as client:
        resp = await client.get("/api/v2rayn-node", headers={"X-SmartTun-Token": token})
        assert resp.status_code == 200
        body = resp.json()
        assert "found" in body
        assert "active_node" in body

    runtime.stop()

    # 2. _hidden_subprocess_run 在 Windows 上必须同时设置 CREATE_NO_WINDOW 与 SW_HIDE
    captured_kwargs: dict[str, object] = {}

    def _fake_run(cmd: list[str], **kwargs: object) -> object:
        captured_kwargs.update(kwargs)

        class _Dummy:
            returncode = 0
            stdout = ""
            stderr = ""

        return _Dummy()

    monkeypatch.setattr("smarttun.launcher.subprocess.run", _fake_run)
    launcher._hidden_subprocess_run(["schtasks", "/Query", "/TN", launcher.COMPANION_TASK_NAME])
    import sys

    if sys.platform == "win32":
        assert captured_kwargs.get("creationflags") == 0x08000000
        si = captured_kwargs.get("startupinfo")
        assert si is not None
        assert getattr(si, "wShowWindow", None) == 0


def test_companion_task_xml_and_pending_window_show() -> None:
    """验证伴生计划任务 XML 电池/超时配置与 XML 转义，以及窗口未就绪前的唤醒事件排队。"""
    import xml.etree.ElementTree as ET

    from smarttun.desktop_window import SmartTunDesktopWindow
    from smarttun.launcher import _build_companion_task_xml

    xml_str = _build_companion_task_xml(
        command=r"C:\Apps\A&B\SmartTun.exe",
        arguments="start --companion --no-browser --foreground",
        working_dir=r"C:\Apps\A&B",
        user_id=r"HOST\Alice",
    )
    root = ET.fromstring(xml_str.encode("utf-16"))
    assert "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>" in xml_str
    assert "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>" in xml_str
    assert "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>" in xml_str
    assert "<RunLevel>HighestAvailable</RunLevel>" in xml_str
    assert "A&amp;B" in xml_str
    assert root.tag.endswith("Task")

    win = SmartTunDesktopWindow(url="http://127.0.0.1:17890", start_hidden=True)
    assert win._pending_show is False
    win.show_and_focus()
    assert win._pending_show is True
