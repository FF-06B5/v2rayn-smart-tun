"""持久化配置管理与内置安全排除名单。

配置默认存储在 `%APPDATA%/v2rayn-smart-tun/config.json`，
也可通过环境变量 `SMARTTUN_CONFIG` 指定便携模式路径。
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from smarttun.models import AppPolicy, AppRule

# 绝对不可被拦截的系统核心进程与代理核心进程（防止无限回环或系统断网）
DEFAULT_EXCLUDED_PROCESSES: frozenset[str] = frozenset(
    {
        "system",
        "system idle process",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "dns.exe",
        # 代理客户端与内核（严禁自环拦截）
        "v2rayn.exe",
        "xray.exe",
        "v2ray.exe",
        "sing-box.exe",
        "mihomo.exe",
        "mihomo-windows-amd64-compatible.exe",
        "mihomo-windows-amd64-v1.exe",
        "clash.exe",
        "clash-verge.exe",
        "clash-verge-service.exe",
        "clash-meta.exe",
        "smarttun.exe",
    }
)


class SmartTunConfig(BaseModel):
    """SmartTun 完整配置结构。"""

    upstream_host: str = "127.0.0.1"
    upstream_port: int = 10808
    upstream_username: str | None = None
    upstream_password: str | None = None
    # 可选：为 force_proxy 单独指定纯代理上游端口；为空时与 upstream_port 共用
    force_proxy_upstream_port: int | None = None

    v2rayn_dir: str | None = None
    geoip_mmdb_path: str | None = None
    remote_dns_server: str = "1.1.1.1"
    remote_dns_port: int = 53

    # 本地转发与控制面板端口
    local_tcp_relay_port: int = 17891
    local_udp_relay_port: int = 17892
    web_host: str = "127.0.0.1"
    web_port: int = 17890

    # 自动诊断与伴生安全参数
    auto_recommend_threshold: int = 60
    notify_on_recommendation: bool = True
    strict_kill_switch: bool = False
    companion_popup_on_v2rayn: bool = True
    ui_language: Literal["zh", "en"] = "zh"
    ui_theme: Literal["light", "dark"] = "light"

    # 额外自定义排除进程
    excluded_processes: list[str] = Field(default_factory=list)

    # 每个软件的三档策略表（key 为规范化小写的 exe_name）
    rules: dict[str, AppRule] = Field(default_factory=dict)

    def normalized_exclusions(self) -> set[str]:
        return set(DEFAULT_EXCLUDED_PROCESSES) | {p.lower() for p in self.excluded_processes}

    def get_rule(self, exe_name: str) -> AppRule | None:
        return self.rules.get(exe_name.lower())

    def set_rule(self, rule: AppRule) -> None:
        key = rule.exe_name.lower()
        rule.exe_name = key
        self.rules[key] = rule

    def remove_rule(self, exe_name: str) -> bool:
        return self.rules.pop(exe_name.lower(), None) is not None

    def set_policy(self, exe_name: str, policy: AppPolicy, exe_path: str | None = None) -> AppRule:
        key = exe_name.lower()
        existing = self.rules.get(key)
        if existing:
            existing.policy = policy
            if exe_path and not existing.exe_path:
                existing.exe_path = exe_path
            return existing
        rule = AppRule(exe_name=key, exe_path=exe_path, policy=policy)
        self.rules[key] = rule
        return rule


def default_config_path() -> Path:
    """获取默认配置文件路径。"""
    env_path = os.environ.get("SMARTTUN_CONFIG")
    if env_path:
        return Path(env_path)
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / "v2rayn-smart-tun" / "config.json"
    return Path.home() / ".v2rayn-smart-tun" / "config.json"


def default_runtime_dir() -> Path:
    """获取 WinDivert 驱动与运行缓存目录。"""
    env_dir = os.environ.get("SMARTTUN_RUNTIME_DIR")
    if env_dir:
        return Path(env_dir)
    # 开发态优先放在项目根目录的 .runtime，独立 EXE 统一存放于 AppData
    if not getattr(sys, "frozen", False):
        cwd_runtime = Path.cwd() / ".runtime"
        if (Path.cwd() / "pyproject.toml").exists():
            return cwd_runtime
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / "v2rayn-smart-tun" / "runtime"
    return Path.home() / ".v2rayn-smart-tun" / "runtime"


class ConfigManager:
    """线程安全的配置读写管理器。"""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or default_config_path()
        self.config = self.load()

    def load(self) -> SmartTunConfig:
        if self.path.exists():
            try:
                raw = self.path.read_text(encoding="utf-8")
                return SmartTunConfig.model_validate_json(raw)
            except Exception:
                return SmartTunConfig()
        return SmartTunConfig()

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_name(f"{self.path.name}.{os.getpid()}.tmp")
        tmp_path.write_text(
            self.config.model_dump_json(indent=2),
            encoding="utf-8",
        )
        os.replace(tmp_path, self.path)
