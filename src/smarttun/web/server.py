"""FastAPI 本地控制面板 API 与 WebSocket 实时事件推送服务（安全加固版）。

纵深防御措施：
1. 仅绑定 `127.0.0.1:17890`，绝不对局域网开放；
2. 严格 `Host` 白名单校验，彻底阻断 DNS Rebinding 攻击；
3. 严格 `Origin` 校验 + 每次启动随机生成 256-bit 会话令牌 `X-SmartTun-Token`，
   阻断任意外部网页发起的跨站 CSRF 与 WebSocket 劫持；
4. 响应强制附带严格 `Content-Security-Policy`（无 `'unsafe-inline'`）、`X-Frame-Options: DENY` 等安全头；
5. `/api/app-icon` 拒绝 UNC 网络路径与非 `.exe` 路径，防止 SMB NTLM 泄漏。
"""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import re
import secrets
import sys
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from smarttun import __version__
from smarttun.config import default_runtime_dir
from smarttun.icons import ensure_app_ico, get_exe_icon_png, render_favicon_png_bytes
from smarttun.interceptor.driver_setup import (
    download_and_install_windivert,
    relaunch_as_admin,
)
from smarttun.launcher import (
    install_companion_task,
    is_companion_task_installed,
    relaunch_current_app,
    uninstall_companion_task,
)
from smarttun.models import AppPolicy, AppRule
from smarttun.runtime import SmartTunRuntime


def _resolve_static_dir() -> Path:
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = Path(meipass) / "smarttun" / "web" / "static"
        if bundled.exists():
            return bundled
    return Path(__file__).parent / "static"


STATIC_DIR = _resolve_static_dir()
_ALLOWED_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1", "testserver"})
_SAFE_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
_CSP_HEADER = (
    "default-src 'self'; "
    "img-src 'self' data:; "
    "style-src 'self'; "
    "script-src 'self'; "
    "connect-src 'self' ws://127.0.0.1:* ws://localhost:*; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)


def _extract_host_only(host_header: str) -> str:
    h = host_header.strip().lower()
    if h.startswith("["):
        end = h.find("]")
        return h[1:end] if end > 0 else h
    return h.split(":", 1)[0]


def _is_allowed_origin(origin: str) -> bool:
    try:
        parsed = urlparse(origin.strip())
    except Exception:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def _validate_host_or_ip(value: str | None) -> str | None:
    if value is None:
        return None
    v = value.strip()
    if not v:
        raise ValueError("主机地址不能为空")
    try:
        ipaddress.ip_address(v)
        return v
    except ValueError:
        pass
    if not _SAFE_HOSTNAME_RE.match(v):
        raise ValueError(f"非法主机名或 IP：{v}")
    return v


class PolicyQuickRequest(BaseModel):
    exe_name: str = Field(..., min_length=1, max_length=200)
    exe_path: str | None = Field(default=None, max_length=512)
    policy: AppPolicy
    only_overseas_ip: bool = False
    drop_quic_udp443: bool = True
    enable_udp_proxy: bool = False
    include_children: bool = True
    note: str = Field(default="", max_length=200)

    @field_validator("exe_name")
    @classmethod
    def _check_exe_name(cls, v: str) -> str:
        s = v.strip().lower()
        if not s or any(ch in s for ch in ("/", "\\", "\x00", "\r", "\n")) or ".." in s:
            raise ValueError("非法进程名")
        return s

    @field_validator("exe_path")
    @classmethod
    def _check_exe_path(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        s = v.strip()
        if s.startswith("\\\\") or s.startswith("//") or any(ch in s for ch in ("\x00", "\r", "\n")):
            raise ValueError("非法可执行文件路径")
        return s


class SettingsUpdateRequest(BaseModel):
    upstream_host: str | None = None
    upstream_port: int | None = Field(default=None, ge=1, le=65535)
    force_proxy_upstream_port: int | None = Field(default=None, ge=0, le=65535)
    v2rayn_dir: str | None = Field(default=None, max_length=512)
    remote_dns_server: str | None = None
    auto_recommend_threshold: int | None = Field(default=None, ge=20, le=100)
    notify_on_recommendation: bool | None = None
    strict_kill_switch: bool | None = None
    companion_popup_on_v2rayn: bool | None = None
    ui_language: Literal["zh", "en"] | None = None
    ui_theme: Literal["light", "dark"] | None = None

    @field_validator("upstream_host", "remote_dns_server")
    @classmethod
    def _check_host(cls, v: str | None) -> str | None:
        return _validate_host_or_ip(v)

    @field_validator("v2rayn_dir")
    @classmethod
    def _check_v2rayn_dir(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return ""
        s = v.strip()
        if s.startswith("\\\\") or s.startswith("//") or any(ch in s for ch in ("\x00", "\r", "\n")):
            raise ValueError("非法目录路径")
        return s


class CompanionTaskRequest(BaseModel):
    enabled: bool


class DoctorRequest(BaseModel):
    exe_name: str = Field(..., min_length=1, max_length=200)
    duration: float = Field(default=10.0, ge=1.0, le=60.0)

    @field_validator("exe_name")
    @classmethod
    def _check_doctor_exe(cls, v: str) -> str:
        s = v.strip().lower()
        if not s or any(ch in s for ch in ("/", "\\", "\x00", "\r", "\n")) or ".." in s:
            raise ValueError("非法进程名")
        return s


def create_app(
    runtime: SmartTunRuntime,
    *,
    on_shutdown: Callable[[], None] | None = None,
    on_show_window: Callable[[], None] | None = None,
) -> FastAPI:
    session_token = secrets.token_urlsafe(32)
    ws_queues: set[asyncio.Queue[dict[str, Any]]] = set()
    event_loop_holder: dict[str, asyncio.AbstractEventLoop | None] = {"loop": None}

    def _enqueue_all(message: dict[str, Any]) -> None:
        for q in list(ws_queues):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(message)
            except asyncio.QueueFull:
                pass

    def _runtime_listener(event_type: str, payload: dict[str, Any]) -> None:
        loop = event_loop_holder["loop"]
        if loop is None or loop.is_closed() or not ws_queues:
            return
        try:
            loop.call_soon_threadsafe(_enqueue_all, {"type": event_type, "data": payload})
        except RuntimeError:
            pass

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        event_loop_holder["loop"] = asyncio.get_running_loop()
        runtime.add_listener(_runtime_listener)
        try:
            yield
        finally:
            runtime.remove_listener(_runtime_listener)

    app = FastAPI(
        title="v2rayn-smart-tun (SmartTun)",
        version=__version__,
        description="v2rayN 零全局 TUN 单进程精准接管与自动诊断面板",
        lifespan=_lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.session_token = session_token

    @app.middleware("http")
    async def _security_guard(request: Request, call_next: Callable) -> Response:
        # 1. Host 白名单校验（彻底阻断 DNS Rebinding 攻击）
        host_header = request.headers.get("host", "")
        if host_header and _extract_host_only(host_header) not in _ALLOWED_HOSTS:
            return JSONResponse({"detail": "Forbidden host"}, status_code=403)

        # 2. Origin 校验（彻底阻断跨站请求伪造 CSRF）
        origin = request.headers.get("origin")
        if origin is not None and not _is_allowed_origin(origin):
            return JSONResponse({"detail": "Forbidden origin"}, status_code=403)

        # 3. 所有 /api/* 接口强制校验 256-bit 会话令牌
        #    例外：
        #    - GET /api/app-icon 仅返回本地只读 PNG 图标（<img> 标签无法附带自定义请求头）
        #    - POST /api/window/show 仅允许无 Origin 的本机 CLI 唤醒，绝不接受浏览器跨站调用
        path = request.url.path
        if path.startswith("/api/"):
            is_icon_get = request.method == "GET" and path == "/api/app-icon"
            is_cli_wake = (
                request.method == "POST"
                and path == "/api/window/show"
                and origin is None
                and request.headers.get("sec-fetch-site") is None
            )
            if not is_icon_get and not is_cli_wake:
                supplied = request.headers.get("x-smarttun-token", "")
                if not hmac.compare_digest(supplied, session_token):
                    return JSONResponse({"detail": "Invalid or missing session token"}, status_code=403)

        response = await call_next(request)
        response.headers["Content-Security-Policy"] = _CSP_HEADER
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        return response

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    async def index() -> HTMLResponse:
        index_html = STATIC_DIR / "index.html"
        if not index_html.exists():
            raise HTTPException(status_code=404, detail="Web UI static files missing")
        boot_id = session_token[:10]
        ui_theme = runtime.config_manager.config.ui_theme
        rendered = (
            index_html.read_text(encoding="utf-8")
            .replace("__SMARTTUN_TOKEN__", session_token)
            .replace("__SMARTTUN_BOOT__", boot_id)
            .replace("__SMARTTUN_THEME__", ui_theme)
        )
        return HTMLResponse(content=rendered, headers={"Cache-Control": "no-store"})

    @app.get("/favicon.ico")
    async def favicon_ico() -> FileResponse:
        ico_path = ensure_app_ico(default_runtime_dir())
        return FileResponse(str(ico_path), media_type="image/x-icon")

    @app.get("/favicon.png")
    async def favicon_png() -> Response:
        return Response(content=render_favicon_png_bytes(), media_type="image/png")

    @app.get("/api/app-icon")
    async def app_icon(exe: str, path: str | None = None) -> Response:
        clean_exe = exe.strip()
        if (
            not clean_exe
            or len(clean_exe) > 200
            or any(ch in clean_exe for ch in ("/", "\\", "\x00", "\r", "\n"))
            or ".." in clean_exe
        ):
            raise HTTPException(status_code=400, detail="Invalid executable name")
        safe_path: str | None = None
        if path:
            # 安全防御：拒绝 UNC 网络路径、盘符相对路径与非 .exe 任意文件（防 Windows SMB NTLM 凭据泄漏）
            stripped = path.strip()
            if (
                not stripped.startswith("\\\\")
                and not stripped.startswith("//")
                and len(stripped) >= 4
                and stripped[0].isalpha()
                and stripped[1] == ":"
                and stripped[2] in ("\\", "/")
            ):
                p = Path(stripped)
                if p.suffix.lower() == ".exe" and p.exists():
                    safe_path = str(p)
        identity = await asyncio.to_thread(runtime.resolve_app_identity, clean_exe, safe_path)
        png = await asyncio.to_thread(
            get_exe_icon_png,
            clean_exe,
            identity.exe_path or safe_path,
            size=32,
            icon_source_path=identity.icon_source_path,
            icon_index=identity.icon_index,
            vendor_key=identity.vendor_key,
        )
        return Response(
            content=png,
            media_type="image/png",
            headers={"Cache-Control": "private, max-age=600"},
        )

    @app.post("/api/window/show")
    async def show_window() -> dict[str, Any]:
        if on_show_window is not None:
            on_show_window()
            return {"shown": True}
        return {"shown": False}

    @app.get("/api/v2rayn-node")
    async def get_v2rayn_node() -> dict[str, Any]:
        """轻量 v2rayN 节点状态增量刷新（仅做只读数据库 mtime 检查，绝不触发任务计划或外部进程）。"""
        await asyncio.to_thread(runtime.sync_v2rayn_node_if_changed)
        return runtime.v2rayn_status.model_dump()

    @app.get("/api/status")
    async def get_status() -> dict[str, Any]:
        cfg = runtime.config_manager.config
        await asyncio.to_thread(runtime.sync_v2rayn_node_if_changed)
        stats = await asyncio.to_thread(runtime.engine.get_stats)
        per_app = await asyncio.to_thread(runtime.engine.get_per_app_status)
        companion_installed = await asyncio.to_thread(is_companion_task_installed)
        return {
            "version": __version__,
            "stats": stats.model_dump(),
            "per_app_status": {k: v.model_dump() for k, v in per_app.items()},
            "paused": runtime.engine.paused,
            "companion_mode": runtime.companion_mode,
            "companion_task_installed": companion_installed,
            "v2rayn": runtime.v2rayn_status.model_dump(),
            "geoip_ready": runtime.geoip.has_database,
            "settings": {
                "upstream_host": cfg.upstream_host,
                "upstream_port": cfg.upstream_port,
                "force_proxy_upstream_port": cfg.force_proxy_upstream_port,
                "v2rayn_dir": cfg.v2rayn_dir,
                "remote_dns_server": cfg.remote_dns_server,
                "auto_recommend_threshold": cfg.auto_recommend_threshold,
                "notify_on_recommendation": cfg.notify_on_recommendation,
                "strict_kill_switch": cfg.strict_kill_switch,
                "companion_popup_on_v2rayn": cfg.companion_popup_on_v2rayn,
                "ui_language": cfg.ui_language,
                "ui_theme": cfg.ui_theme,
            },
            "rule_count": len(cfg.rules),
        }

    def _enrich_reports(reports: list[Any]) -> list[dict[str, Any]]:
        enriched: list[dict[str, Any]] = []
        for r in reports:
            ident = runtime.resolve_app_identity(r.exe_name, r.exe_path)
            r.identity = ident
            if not r.exe_path and ident.exe_path:
                r.exe_path = ident.exe_path
            enriched.append(r.model_dump())
        return enriched

    @app.get("/api/recommendations")
    async def get_recommendations() -> list[dict[str, Any]]:
        reports = await asyncio.to_thread(
            runtime.engine.analyzer.list_reports, only_recommendations=True
        )
        return await asyncio.to_thread(_enrich_reports, reports)

    @app.get("/api/reports")
    async def get_reports() -> list[dict[str, Any]]:
        reports = await asyncio.to_thread(runtime.engine.analyzer.list_reports)
        return await asyncio.to_thread(_enrich_reports, reports)

    @app.get("/api/rules")
    async def get_rules() -> list[dict[str, Any]]:
        def _build_rules() -> list[dict[str, Any]]:
            rules = list(runtime.config_manager.config.rules.values())
            rules.sort(key=lambda r: r.exe_name)
            items: list[dict[str, Any]] = []
            for r in rules:
                ident = runtime.resolve_app_identity(r.exe_name, r.exe_path)
                data = r.model_dump()
                data["identity"] = ident.model_dump()
                items.append(data)
            return items

        return await asyncio.to_thread(_build_rules)

    @app.post("/api/rules")
    async def upsert_rule(req: PolicyQuickRequest) -> dict[str, Any]:
        rule = AppRule(
            exe_name=req.exe_name,
            exe_path=req.exe_path,
            policy=req.policy,
            only_overseas_ip=req.only_overseas_ip,
            drop_quic_udp443=req.drop_quic_udp443,
            enable_udp_proxy=req.enable_udp_proxy,
            include_children=req.include_children,
            note=req.note,
        )
        saved = await asyncio.to_thread(runtime.set_rule, rule)
        return saved.model_dump()

    @app.delete("/api/rules/{exe_name}")
    async def delete_rule(exe_name: str) -> dict[str, Any]:
        removed = await asyncio.to_thread(runtime.remove_rule, exe_name)
        if not removed:
            raise HTTPException(status_code=404, detail=f"未找到规则：{exe_name}")
        return {"deleted": True, "exe_name": exe_name.lower()}

    @app.get("/api/flows")
    async def get_flows(limit: int = 80) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        return [f.model_dump() for f in runtime.engine.get_recent_flows(limit=safe_limit)]

    @app.get("/api/processes")
    async def get_processes() -> list[dict[str, Any]]:
        return await asyncio.to_thread(runtime.list_running_apps)

    @app.post("/api/doctor")
    async def run_doctor(req: DoctorRequest) -> dict[str, Any]:
        report = await runtime.run_doctor(req.exe_name, duration=req.duration)
        return report.model_dump()

    @app.post("/api/settings")
    async def update_settings(req: SettingsUpdateRequest) -> dict[str, Any]:
        await asyncio.to_thread(
            runtime.update_settings,
            upstream_host=req.upstream_host,
            upstream_port=req.upstream_port,
            force_proxy_upstream_port=req.force_proxy_upstream_port,
            v2rayn_dir=req.v2rayn_dir,
            remote_dns_server=req.remote_dns_server,
            auto_recommend_threshold=req.auto_recommend_threshold,
            notify_on_recommendation=req.notify_on_recommendation,
            strict_kill_switch=req.strict_kill_switch,
            companion_popup_on_v2rayn=req.companion_popup_on_v2rayn,
            ui_language=req.ui_language,
            ui_theme=req.ui_theme,
        )
        return {"ok": True}

    @app.post("/api/control/probe-upstream")
    async def probe_upstream() -> dict[str, Any]:
        ready, latency = await asyncio.to_thread(runtime.engine.probe_upstream_now)
        return {"upstream_ready": ready, "latency_ms": latency}

    @app.post("/api/control/test-node-latency")
    async def test_node_latency() -> dict[str, Any]:
        """经由本地 v2rayN 代理发起真实 204 端到端节点测速。"""
        delay_ms = await asyncio.to_thread(runtime.test_active_node_latency)
        return {
            "delay_ms": delay_ms,
            "active_node": (
                runtime.v2rayn_status.active_node.model_dump()
                if runtime.v2rayn_status.active_node
                else None
            ),
        }

    @app.post("/api/control/setup-driver")
    async def setup_driver() -> dict[str, Any]:
        """界面一键下载并 SHA-256 校验官方 WinDivert 2.2.2 驱动，成功后若为管理员自动热启动接管引擎。"""
        cfg = runtime.config_manager.config
        proxy_url = f"http://{cfg.upstream_host}:{cfg.upstream_port}"
        try:
            dll_path, _sha = await asyncio.to_thread(
                download_and_install_windivert,
                proxy_url=proxy_url,
            )
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

        # 若当前已是管理员且引擎处于只读降级态，自动重启升级为完整 WinDivert 单进程接管
        stats = await asyncio.to_thread(runtime.engine.get_stats)
        if stats.is_admin and stats.mode != "intercept":
            await asyncio.to_thread(runtime.engine.stop, keep_probe=True)
            await asyncio.to_thread(runtime.engine.start)
        return {"ok": True, "dll_path": str(dll_path)}

    @app.post("/api/control/companion-task")
    async def toggle_companion_task(req: CompanionTaskRequest) -> dict[str, Any]:
        project_root = (
            Path(sys.executable).parent
            if getattr(sys, "frozen", False)
            else Path(__file__).resolve().parents[3]
        )
        if req.enabled:
            ok, msg = await asyncio.to_thread(install_companion_task, project_root)
            if ok:
                await asyncio.to_thread(runtime.enable_companion_live)
                msg = "已开启无感伴生并立即生效：关掉 v2rayN 自动休眠，再打开 v2rayN 自动唤醒！"
        else:
            ok, msg = await asyncio.to_thread(uninstall_companion_task)
            await asyncio.to_thread(runtime.disable_companion_live)
        return {"ok": ok, "message": msg, "installed": is_companion_task_installed()}

    @app.post("/api/control/pause")
    async def pause_intercept() -> dict[str, Any]:
        runtime.engine.set_paused(True)
        return {"paused": True}

    @app.post("/api/control/resume")
    async def resume_intercept() -> dict[str, Any]:
        runtime.engine.set_paused(False)
        return {"paused": False}

    @app.post("/api/control/rescan-v2rayn")
    async def rescan_v2rayn() -> dict[str, Any]:
        status = await asyncio.to_thread(runtime.refresh_v2rayn, sync_to_config=True)
        return status.model_dump()

    @app.post("/api/control/elevate")
    async def elevate_admin() -> dict[str, Any]:
        relaunch_args = ["start", "--foreground", "--replace"] if getattr(sys, "frozen", False) else ["start", "--replace"]
        ok = relaunch_as_admin(relaunch_args)
        if ok and on_shutdown is not None:
            loop = asyncio.get_running_loop()
            loop.call_later(0.15, on_shutdown)
        return {"launched": ok}

    @app.post("/api/control/restart")
    async def restart_app() -> dict[str, Any]:
        """平滑重启当前 SmartTun 进程（保持当前权限与伴生模式，自动刷新新版本与图标缓存）。"""
        project_root = (
            Path(sys.executable).parent
            if getattr(sys, "frozen", False)
            else Path(__file__).resolve().parents[3]
        )
        ok = relaunch_current_app(project_root, companion=runtime.companion_mode)
        if ok and on_shutdown is not None:
            loop = asyncio.get_running_loop()
            loop.call_later(0.15, on_shutdown)
        return {"restarting": ok}

    @app.websocket("/ws/events")
    async def ws_events(websocket: WebSocket) -> None:
        # 严格校验 WebSocket Origin 与会话令牌，阻断跨站 WebSocket 劫持
        origin = websocket.headers.get("origin")
        if origin is not None and not _is_allowed_origin(origin):
            await websocket.close(code=1008)
            return
        supplied = websocket.query_params.get("token", "")
        if not hmac.compare_digest(supplied, session_token):
            await websocket.close(code=1008)
            return
        if len(ws_queues) >= 16:
            await websocket.close(code=1008)
            return

        await websocket.accept()
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=128)
        ws_queues.add(queue)
        try:
            stats = await asyncio.to_thread(runtime.engine.get_stats)
            per_app = await asyncio.to_thread(runtime.engine.get_per_app_status)
            await websocket.send_json(
                {
                    "type": "heartbeat",
                    "data": {
                        "stats": stats.model_dump(),
                        "per_app_status": {k: v.model_dump() for k, v in per_app.items()},
                        "paused": runtime.engine.paused,
                    },
                }
            )
            while True:
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=2.0)
                    await websocket.send_json(msg)
                except TimeoutError:
                    stats = await asyncio.to_thread(runtime.engine.get_stats)
                    per_app = await asyncio.to_thread(runtime.engine.get_per_app_status)
                    await websocket.send_json(
                        {
                            "type": "heartbeat",
                            "data": {
                                "stats": stats.model_dump(),
                                "per_app_status": {k: v.model_dump() for k, v in per_app.items()},
                                "paused": runtime.engine.paused,
                            },
                        }
                    )
        except (WebSocketDisconnect, RuntimeError, Exception):
            pass
        finally:
            ws_queues.discard(queue)

    return app
