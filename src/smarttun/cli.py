"""SmartTun 命令行入口（Typer + Rich）。

支持核心命令：
- `smarttun start`          启动单进程接管引擎 + Web 面板 + Windows 系统托盘
- `smarttun doctor <exe>`   对指定软件执行零成本网络体检并打印证据链
- `smarttun watch`          实时在终端观测绕过代理的可疑软件
- `smarttun detect-v2rayn`  检查本机 v2rayN 端口、TUN 冲突与离线 GeoIP 库
- `smarttun setup-driver`   自动下载校验官方 WinDivert 2.2.2 签名驱动
- `smarttun rule ...`       命令行管理单软件三档策略
"""

from __future__ import annotations

import asyncio
import socket
import sys
import threading
import time
from pathlib import Path

import httpx
import psutil
import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from smarttun import __version__
from smarttun.config import ConfigManager
from smarttun.interceptor.driver_setup import (
    download_and_install_windivert,
    find_windivert_dll,
    is_admin,
)
from smarttun.launcher import (
    install_companion_task,
    install_v2rayn_launcher,
    is_companion_task_installed,
    is_fullscreen_app_active,
    launch_detached_desktop,
    open_dashboard_window,
    run_companion_task_now,
    uninstall_companion_task,
)
from smarttun.models import AppPolicy, DiagnosisReport
from smarttun.runtime import SmartTunRuntime
from smarttun.v2rayn.detector import detect_v2rayn
from smarttun.web.server import create_app

app = typer.Typer(
    name="smarttun",
    help="v2rayN 零全局 TUN 单进程精准接管与自动诊断伴侣工具",
    no_args_is_help=True,
)
rule_app = typer.Typer(help="管理单个软件的三档接管策略（smart_proxy / force_proxy / direct_bypass）")
app.add_typer(rule_app, name="rule")
console = Console()


def _render_report(report: DiagnosisReport) -> None:
    verdict_badge = {
        "needs_intercept": "[bold red]建议接管（绕过代理）[/bold red]",
        "proxy_ok": "[bold green]正常走代理（无需接管）[/bold green]",
        "domestic_direct_ok": "[bold cyan]国内直连正常（适合直连加速）[/bold cyan]",
        "inconclusive": "[bold yellow]样本不足（请触发联网后再试）[/bold yellow]",
    }[report.verdict]

    lines = [
        f"目标进程：[bold]{report.exe_name}[/bold]",
        f"诊断结论：{verdict_badge}    评分：[bold]{report.score}/100[/bold]    置信度：{int(report.confidence * 100)}%",
        f"推荐策略：[bold magenta]{report.recommended_policy.value}[/bold magenta]",
        f"统计概览：总连接 {report.total_connections} | 走代理 {report.proxy_connections} | "
        f"海外直连 TCP {report.overseas_direct_tcp} | QUIC(UDP443) {report.quic_attempts} | "
        f"国内直连 {report.cn_direct_connections} | DNS泄漏 {report.dns_leaks}",
    ]
    if report.reasons:
        lines.append("\n判定依据：")
        for r in report.reasons:
            lines.append(f"  • {r}")

    console.print(Panel("\n".join(lines), title="SmartTun 网络证据体检报告", border_style="cyan"))

    if report.evidences:
        table = Table(title="捕获到的关键连接证据（最近 15 条）", show_lines=False)
        table.add_column("类型", style="yellow")
        table.add_column("进程 (PID)", style="cyan")
        table.add_column("协议", style="magenta")
        table.add_column("目标地址", style="green")
        table.add_column("地区", style="blue")
        table.add_column("说明")
        for ev in report.evidences[-15:]:
            table.add_row(
                ev.kind,
                f"{ev.process_name} ({ev.pid})",
                ev.protocol,
                f"{ev.remote_ip}:{ev.remote_port}",
                ev.country_code or "-",
                ev.summary,
            )
        console.print(table)


@app.command("detect-v2rayn")
def cmd_detect_v2rayn(
    v2rayn_dir: str | None = typer.Option(None, "--v2rayn-dir", help="手动指定 v2rayN 安装目录"),
) -> None:
    """探测本机 v2rayN 配置、代理端口、TUN 开关与离线 GeoIP 库。"""
    status = detect_v2rayn(preferred_dir=v2rayn_dir)
    table = Table(title=f"v2rayN 环境探测（SmartTun v{__version__}）")
    table.add_column("检测项", style="cyan")
    table.add_column("结果", style="white")

    table.add_row("v2rayN 目录", status.install_dir or "[yellow]未找到[/yellow]")
    table.add_row("本地混合代理", f"{status.proxy_host}:{status.proxy_port} (UDP={'开启' if status.udp_enabled else '关闭'})")
    table.add_row("系统代理状态", "[green]已开启[/green]" if status.sys_proxy_enabled else "[yellow]未开启[/yellow]")
    table.add_row("全局 TUN 状态", "[red]已开启（建议关闭）[/red]" if status.tun_enabled else "[green]已关闭（推荐）[/green]")
    table.add_row("离线 GeoIP 库", status.geoip_mmdb_path or "[yellow]未找到 Country.mmdb[/yellow]")
    table.add_row("运行进程", f"v2rayN={'运行中' if status.v2rayn_running else '未运行'} | Core={'运行中' if status.core_running else '未运行'}")
    table.add_row("当前权限", "[green]管理员[/green]" if is_admin() else "[yellow]普通权限（仅只读体检）[/yellow]")
    table.add_row("WinDivert 驱动", str(find_windivert_dll() or "[yellow]未下载（运行 smarttun setup-driver）[/yellow]"))
    console.print(table)

    for w in status.warnings:
        console.print(f"[yellow]⚠ {w}[/yellow]")


@app.command("setup-driver")
def cmd_setup_driver(
    force: bool = typer.Option(False, "--force", help="强制重新下载覆盖现有驱动"),
) -> None:
    """自动下载官方签名 WinDivert 2.2.2 (x64) 驱动并校验 SHA-256。"""
    console.print("[cyan]正在从 WinDivert 官方源下载并校验 WinDivert 2.2.2 (x64)...[/cyan]")
    try:
        dll_path, sha256 = download_and_install_windivert(force=force)
    except Exception as exc:
        console.print(f"[bold red]驱动安装失败：[/bold red]{exc}")
        raise typer.Exit(code=1) from exc
    console.print(f"[bold green]✓ WinDivert 驱动已就绪：[/bold green]{dll_path}")
    console.print(f"  SHA-256: [dim]{sha256}[/dim]")


@app.command("doctor")
def cmd_doctor(
    exe_name: str = typer.Argument(..., help="要体检的程序名（例如 curl.exe / discord.exe）"),
    duration: float = typer.Option(12.0, "--duration", "-d", help="体检持续秒数"),
    v2rayn_dir: str | None = typer.Option(None, "--v2rayn-dir", help="手动指定 v2rayN 目录"),
) -> None:
    """对指定软件运行一次零成本网络体检，判断其是否需要单进程接管。"""
    runtime = SmartTunRuntime(v2rayn_dir_override=v2rayn_dir)
    console.print(
        f"[cyan]开始对 [bold]{exe_name}[/bold] 体检 {duration:.0f} 秒"
        f"（代理基准：{runtime.config_manager.config.upstream_host}:{runtime.config_manager.config.upstream_port}，"
        f"GeoIP={'已加载' if runtime.geoip.has_database else '未加载'}）...[/cyan]"
    )
    console.print("[dim]请在体检期间操作目标软件触发联网/登录请求。[/dim]")
    try:
        report = asyncio.run(runtime.run_doctor(exe_name, duration=duration))
        _render_report(report)
    finally:
        runtime.stop()


@app.command("watch")
def cmd_watch(
    v2rayn_dir: str | None = typer.Option(None, "--v2rayn-dir", help="手动指定 v2rayN 目录"),
) -> None:
    """在终端实时观测全机绕过系统代理的可疑软件（按 Ctrl+C 退出）。"""
    runtime = SmartTunRuntime(v2rayn_dir_override=v2rayn_dir)

    def _on_event(ev_type: str, payload: dict) -> None:
        if ev_type == "recommendation":
            console.print(
                f"\n[bold red]★ 发现需接管软件：{payload['exe_name']}[/bold red] "
                f"(评分 {payload['score']}，推荐 {payload['recommended_policy']})"
            )
            for reason in payload.get("reasons", []):
                console.print(f"   • {reason}")
            console.print(
                f"   [dim]一键接管命令：smarttun rule set {payload['exe_name']} {payload['recommended_policy']}[/dim]"
            )

    runtime.add_listener(_on_event)
    stats = runtime.start(readonly_only=True)
    console.print(
        f"[green]SmartTun 实时观测已启动（模式：{stats.mode}，代理基准："
        f"{runtime.config_manager.config.upstream_host}:{runtime.config_manager.config.upstream_port}）。"
        "按 Ctrl+C 停止...[/green]"
    )
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        console.print("\n[yellow]正在停止观测...[/yellow]")
    finally:
        runtime.stop()


@app.command("start")
def cmd_start(
    no_tray: bool = typer.Option(False, "--no-tray", help="不启动系统托盘图标，仅运行窗口/服务"),
    no_browser: bool = typer.Option(False, "--no-browser", help="启动时静默收进托盘，不立即弹出主窗口"),
    browser: bool = typer.Option(False, "--browser", help="使用外部浏览器替代原生桌面窗口"),
    foreground: bool = typer.Option(
        False, "--foreground", "-f", help="留在当前终端前台运行（调试用）；默认自动脱离黑框独立运行"
    ),
    readonly: bool = typer.Option(False, "--readonly", help="强制以只读观测模式启动，不开启拦截"),
    companion: bool = typer.Option(
        False, "--companion", help="无感伴生模式：随 v2rayN 启动自动唤醒接管，关闭 v2rayN 自动静默休眠"
    ),
    follow_v2rayn: bool = typer.Option(
        False, "--follow-v2rayn", help="跟随 v2rayN 生命周期：当 v2rayN 退出时自动关闭 SmartTun"
    ),
    replace: bool = typer.Option(
        False, "--replace", hidden=True, help="内部参数：管理员提权重启时等待旧实例退出释放端口"
    ),
    v2rayn_dir: str | None = typer.Option(None, "--v2rayn-dir", help="手动指定 v2rayN 目录"),
    port: int | None = typer.Option(None, "--port", help="覆盖本地控制面板端口"),
) -> None:
    """启动 SmartTun 完整伴侣服务（单进程接管引擎 + 原生桌面窗口 + 系统托盘）。"""
    # 默认脱离 PowerShell 独立后台运行：关闭黑框终端绝不会杀掉 SmartTun！
    if not foreground and not no_tray:
        # 若已安装伴生计划任务且未传特殊覆盖参数，也自动带上 --companion 让伴生模式立刻工作
        auto_companion = companion or is_companion_task_installed()
        args = ["start", "--foreground"]
        if no_browser:
            args.append("--no-browser")
        if browser:
            args.append("--browser")
        if readonly:
            args.append("--readonly")
        if auto_companion:
            args.append("--companion")
        if follow_v2rayn:
            args.append("--follow-v2rayn")
        if replace:
            args.append("--replace")
        if v2rayn_dir:
            args.extend(["--v2rayn-dir", v2rayn_dir])
        if port is not None:
            args.extend(["--port", str(port)])

        if launch_detached_desktop(Path.cwd(), args):
            console.print(
                "[bold green]✓ SmartTun 已脱离终端独立启动！[/bold green]"
                " 你现在可以放心关闭这个 PowerShell 窗口，软件会在托盘与桌面继续运行。"
            )
            return

    runtime = SmartTunRuntime(v2rayn_dir_override=v2rayn_dir)
    cfg = runtime.config_manager.config
    web_port = port or cfg.web_port
    dashboard_url = f"http://{cfg.web_host}:{web_port}"

    if replace:
        # 重启或提权重启场景：等待旧进程退出并释放本地控制面板端口与驱动（最长 6 秒）
        wait_until = time.monotonic() + 6.0
        while time.monotonic() < wait_until:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                if probe.connect_ex((cfg.web_host, web_port)) != 0:
                    break
            time.sleep(0.15)

    # 单实例端口预检：若已有实例运行，直接通知它置顶唤醒唯一窗口
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        if probe.connect_ex((cfg.web_host, web_port)) == 0:
            if not no_browser:
                woke = False
                try:
                    resp = httpx.post(f"{dashboard_url}/api/window/show", timeout=1.5)
                    woke = resp.status_code == 200 and bool(resp.json().get("shown"))
                except Exception:
                    woke = False
                if not woke:
                    open_dashboard_window(dashboard_url)
            console.print(
                f"[bold green]✓ 检测到 SmartTun 已在运行（{dashboard_url}），已直接置顶唤醒现有窗口。[/bold green]"
            )
            runtime.stop()
            return

    effective_companion = companion or is_companion_task_installed()
    stats = (
        runtime.start_companion(readonly_only=readonly)
        if effective_companion
        else runtime.start(readonly_only=readonly)
    )
    console.print(
        Panel(
            f"运行模式：[bold]{'WinDivert 单进程透明接管' if stats.mode == 'intercept' else '只读诊断观测（需管理员+驱动开启接管）'}[/bold]\n"
            f"上游代理：{cfg.upstream_host}:{cfg.upstream_port}    GeoIP：{'已就绪' if runtime.geoip.has_database else '未加载'}\n"
            f"本地接口：[link={dashboard_url}]{dashboard_url}[/link]\n"
            + (f"[yellow]提示：{stats.last_error}[/yellow]" if stats.last_error else "[green]已就绪，其他国内软件零虚拟网卡直连！[/green]"),
            title=f"v2rayn-smart-tun v{__version__}",
            border_style="green" if stats.mode == "intercept" else "blue",
        )
    )

    shutdown_holder: dict[str, object] = {"fn": None}
    show_window_holder: dict[str, object] = {"fn": None}

    fastapi_app = create_app(
        runtime,
        on_shutdown=lambda: shutdown_holder["fn"]() if callable(shutdown_holder["fn"]) else None,
        on_show_window=lambda: show_window_holder["fn"]() if callable(show_window_holder["fn"]) else None,
    )
    has_tty_stdio = bool(
        not getattr(sys, "frozen", False)
        and sys.stdout is not None
        and sys.stderr is not None
        and getattr(sys.stdout, "isatty", lambda: False)()
    )
    uv_config = uvicorn.Config(
        fastapi_app,
        host=cfg.web_host,
        port=web_port,
        log_level="warning",
        log_config=uvicorn.config.LOGGING_CONFIG if has_tty_stdio else None,
    )
    server = uvicorn.Server(uv_config)

    if follow_v2rayn:
        def _watch_v2rayn() -> None:
            saw_v2rayn = False
            while True:
                time.sleep(2.5)
                running = any(
                    (p.info.get("name") or "").lower() == "v2rayn.exe"
                    for p in psutil.process_iter(attrs=["name"])
                )
                if running:
                    saw_v2rayn = True
                elif saw_v2rayn:
                    fn = shutdown_holder["fn"]
                    if callable(fn):
                        fn()
                    break

        threading.Thread(target=_watch_v2rayn, name="smarttun-v2rayn-watcher", daemon=True).start()

    # 模式 A：显式要求使用外部浏览器或非桌面环境
    if browser:
        if not no_browser:
            threading.Timer(0.9, lambda: open_dashboard_window(dashboard_url)).start()
        show_window_holder["fn"] = lambda: open_dashboard_window(dashboard_url)

        if no_tray:
            def _shutdown_no_tray() -> None:
                server.should_exit = True
                runtime.stop()

            shutdown_holder["fn"] = _shutdown_no_tray
            try:
                server.run()
            except KeyboardInterrupt:
                pass
            finally:
                runtime.stop()
            return

        web_thread = threading.Thread(target=server.run, name="smarttun-web", daemon=True)
        web_thread.start()

        from smarttun.tray import SmartTunTray

        tray_holder: dict[str, SmartTunTray | None] = {"tray": None}

        def _shutdown_browser_tray() -> None:
            t = tray_holder["tray"]
            if t is not None:
                t.stop()
            server.should_exit = True
            runtime.stop()

        shutdown_holder["fn"] = _shutdown_browser_tray
        tray = SmartTunTray(
            runtime=runtime,
            dashboard_url=dashboard_url,
            on_quit=_shutdown_browser_tray,
            on_open_window=lambda: open_dashboard_window(dashboard_url),
        )
        tray_holder["tray"] = tray
        try:
            tray.run_blocking()
        except KeyboardInterrupt:
            _shutdown_browser_tray()
        return

    # 模式 B（默认）：真正的原生无边框 WebView2 桌面软件窗口 + 专属任务栏图标 + 单实例托盘
    web_thread = threading.Thread(target=server.run, name="smarttun-web", daemon=True)
    web_thread.start()

    # 等待本地 API 端口监听就绪（通常 < 150ms），避免原生窗口首帧闪白或报错
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            if probe.connect_ex((cfg.web_host, web_port)) == 0:
                break
        time.sleep(0.05)

    from smarttun.desktop_window import SmartTunDesktopWindow

    tray_ref: dict[str, object] = {"tray": None}
    cleaned_up = threading.Event()

    def _cleanup_all() -> None:
        if cleaned_up.is_set():
            return
        cleaned_up.set()
        t = tray_ref["tray"]
        if t is not None:
            try:
                t.stop()  # type: ignore[attr-defined]
            except Exception:
                pass
        server.should_exit = True
        runtime.stop()

    desktop_win = SmartTunDesktopWindow(
        url=dashboard_url,
        hide_on_close=not no_tray,
        start_hidden=no_browser,
        dark_mode=cfg.ui_theme == "dark",
        on_exit=_cleanup_all,
    )

    def _shutdown_native() -> None:
        desktop_win.quit()
        _cleanup_all()

    shutdown_holder["fn"] = _shutdown_native
    show_window_holder["fn"] = desktop_win.show_and_focus

    # 伴生联动：当检测到 v2rayN 打开时按配置自动弹出主窗口（全屏游戏时绝不抢焦点），关闭 v2rayN 时自动收进托盘
    def _companion_window_listener(event_type: str, _payload: dict) -> None:
        if event_type == "companion_wake" and runtime.config_manager.config.companion_popup_on_v2rayn:
            if not is_fullscreen_app_active():
                desktop_win.show_and_focus()
        elif event_type == "companion_sleep":
            desktop_win.hide_or_quit()

    runtime.add_listener(_companion_window_listener)

    # 若伴生开机自启时 v2rayN 已经抢先启动运行，在 WebView2 就绪后同样按配置自动弹出主窗口
    if (
        effective_companion
        and no_browser
        and runtime.config_manager.config.companion_popup_on_v2rayn
        and runtime.engine.get_stats().running
        and not is_fullscreen_app_active()
    ):
        desktop_win.show_and_focus()

    if not no_tray:
        from smarttun.tray import SmartTunTray

        tray = SmartTunTray(
            runtime=runtime,
            dashboard_url=dashboard_url,
            on_quit=_shutdown_native,
            on_open_window=desktop_win.show_and_focus,
        )
        tray_ref["tray"] = tray
        tray.start_detached()

    try:
        desktop_win.run_blocking()
    except KeyboardInterrupt:
        _shutdown_native()
    finally:
        _cleanup_all()


@app.command("enable-companion")
def cmd_enable_companion() -> None:
    """开启无感伴生模式：注册高权限计划任务并立刻在后台拉起伴生守护（免重启生效）。"""
    project_root = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path.cwd()
    ok, msg = install_companion_task(project_root)
    if ok:
        started = run_companion_task_now()
        console.print(f"[bold green]✓ {msg}[/bold green]")
        if started:
            console.print("[green]✓ 已立刻在后台启动免黑框伴生守护，现在打开/关闭 v2rayN 即可看到自动联动！[/green]")
    else:
        console.print(f"[bold red]✗ {msg}[/bold red]")
        raise typer.Exit(code=1)


@app.command("disable-companion")
def cmd_disable_companion() -> None:
    """关闭无感伴生模式并移除 Windows 计划任务。"""
    ok, msg = uninstall_companion_task()
    if ok:
        console.print(f"[bold green]✓ {msg}[/bold green]")
    else:
        console.print(f"[bold yellow]{msg}[/bold yellow]")


@app.command("install-launcher")
def cmd_install_launcher(
    v2rayn_dir: str | None = typer.Option(None, "--v2rayn-dir", help="手动指定 v2rayN 安装目录"),
    no_desktop: bool = typer.Option(False, "--no-desktop", help="不创建桌面快捷方式，仅生成脚本"),
) -> None:
    """生成“v2rayN + 智能TUN”一键联动启动器（双击即同时启动 v2rayN 与 SmartTun 独立窗口）。"""
    project_root = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path.cwd()
    try:
        ps1_path, lnk_path = install_v2rayn_launcher(
            project_root,
            v2rayn_dir=v2rayn_dir,
            create_desktop_shortcut=not no_desktop,
        )
    except Exception as exc:
        console.print(f"[bold red]创建联动启动器失败：[/bold red]{exc}")
        raise typer.Exit(code=1) from exc
    console.print(f"[bold green]✓ 联动启动脚本已生成：[/bold green]{ps1_path}")
    if lnk_path:
        console.print(f"[bold green]✓ 桌面快捷方式已创建：[/bold green]{lnk_path}")
        console.print("[dim]以后直接双击桌面的“v2rayN (智能TUN版)”图标，就会自动同时启动 v2rayN 和 SmartTun！[/dim]")


@rule_app.command("list")
def cmd_rule_list() -> None:
    """查看所有已保存的单软件接管规则。"""
    cm = ConfigManager()
    table = Table(title="SmartTun 单软件接管规则")
    table.add_column("进程名", style="cyan")
    table.add_column("策略", style="magenta")
    table.add_column("仅拦海外 IP")
    table.add_column("阻断 QUIC")
    table.add_column("UDP 代理")
    table.add_column("含子进程")
    for r in sorted(cm.config.rules.values(), key=lambda x: x.exe_name):
        table.add_row(
            r.exe_name,
            r.policy.value,
            "是" if r.only_overseas_ip else "否",
            "是" if r.drop_quic_udp443 else "否",
            "是" if r.enable_udp_proxy else "否",
            "是" if r.include_children else "否",
        )
    console.print(table)


@rule_app.command("set")
def cmd_rule_set(
    exe_name: str = typer.Argument(..., help="进程名，例如 discord.exe"),
    policy: AppPolicy = typer.Argument(..., help="策略：smart_proxy / force_proxy / direct_bypass"),
    only_overseas_ip: bool = typer.Option(False, "--only-overseas", help="仅拦截海外 IP"),
    enable_udp: bool = typer.Option(False, "--enable-udp", help="开启 SOCKS5 UDP 转发"),
) -> None:
    """新增或修改单个软件的接管策略。"""
    cm = ConfigManager()
    rule = cm.config.set_policy(exe_name, policy)
    rule.only_overseas_ip = only_overseas_ip
    rule.enable_udp_proxy = enable_udp
    cm.save()
    console.print(f"[green]✓ 已保存规则：{rule.exe_name} -> {rule.policy.value}[/green]")


@rule_app.command("remove")
def cmd_rule_remove(exe_name: str = typer.Argument(..., help="要删除规则的进程名")) -> None:
    """移除某个软件的规则。"""
    cm = ConfigManager()
    if cm.config.remove_rule(exe_name):
        cm.save()
        console.print(f"[green]✓ 已删除规则：{exe_name.lower()}[/green]")
    else:
        console.print(f"[yellow]未找到规则：{exe_name.lower()}[/yellow]")
