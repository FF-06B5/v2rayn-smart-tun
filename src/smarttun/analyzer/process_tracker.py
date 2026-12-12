"""进程信息缓存、父子进程树继承以及 `(协议, 本地端口) -> PID` 高速查找表。

为什么必须追踪“父子进程树”？
现代桌面软件（尤其是 Electron 应用、游戏启动器、IDE）往往有一个主进程
（例如 `antigravity.exe` / `discord.exe`），但真正发网络请求的经常是它拉起的
子进程（例如 `renderer`、`network service`、`helper.exe`）。
如果只匹配单个 PID，就会漏掉子进程流量！
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass

import psutil

from smarttun.models import AppRule

# 遇到这些常见的系统外壳/终端进程时停止向上追溯“根应用名”，避免把所有打开的软件都归到 explorer.exe
SHELL_BOUNDARY_PROCESSES: frozenset[str] = frozenset(
    {
        "explorer.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "windowsterminal.exe",
        "conhost.exe",
        "services.exe",
        "svchost.exe",
        "wininit.exe",
        "taskhostw.exe",
        "sihost.exe",
        "system",
        "system idle process",
        "smss.exe",
    }
)


@dataclass(slots=True)
class ProcessMeta:
    pid: int
    name: str
    exe_path: str | None
    ppid: int
    fetched_at: float


@dataclass(slots=True)
class SocketOwner:
    pid: int
    updated_at: float


class ProcessTracker:
    """线程安全的进程树追踪器与本地端口归属索引。"""

    def __init__(self, meta_ttl: float = 15.0, socket_ttl: float = 120.0) -> None:
        self._lock = threading.RLock()
        self._meta_ttl = meta_ttl
        self._socket_ttl = socket_ttl
        self._proc_cache: dict[int, ProcessMeta] = {}
        # key: (protocol_upper, local_port) -> SocketOwner
        self._socket_map: dict[tuple[str, int], SocketOwner] = {}
        # 热路径缓存：(pid, rules_version) -> (matched_rule, proc_name, cached_at)
        self._pid_rule_cache: dict[tuple[int, int], tuple[AppRule | None, str, float]] = {}
        self._last_psutil_refresh: float = 0.0
        self._refresh_in_progress: bool = False
        self.self_pid: int = os.getpid()

    def get_process_meta(self, pid: int) -> ProcessMeta | None:
        """获取指定 PID 的进程名、路径和父进程 PID（带短期缓存）。"""
        if pid <= 4:
            return ProcessMeta(pid=pid, name="system", exe_path=None, ppid=0, fetched_at=time.time())

        now = time.time()
        with self._lock:
            cached = self._proc_cache.get(pid)
            if cached is not None and (now - cached.fetched_at) < self._meta_ttl:
                return cached

        try:
            proc = psutil.Process(pid)
            name = proc.name().lower()
            try:
                exe_path = proc.exe()
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                exe_path = None
            try:
                ppid = proc.ppid()
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                ppid = 0
            meta = ProcessMeta(pid=pid, name=name, exe_path=exe_path, ppid=ppid, fetched_at=now)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, ValueError):
            return None

        with self._lock:
            self._proc_cache[pid] = meta
        return meta

    def get_ancestry_names(self, pid: int, max_depth: int = 8) -> list[str]:
        """返回 `[当前进程名, 父进程名, 祖父进程名, ...]`，到外壳边界进程时停止。"""
        names: list[str] = []
        visited: set[int] = set()
        current = pid

        for _ in range(max_depth):
            if current <= 4 or current in visited:
                break
            visited.add(current)
            meta = self.get_process_meta(current)
            if meta is None:
                break
            if names and meta.name in SHELL_BOUNDARY_PROCESSES:
                break
            names.append(meta.name)
            if meta.ppid <= 4 or meta.ppid == current:
                break
            current = meta.ppid

        return names

    def resolve_root_process_name(self, pid: int) -> str:
        """解析该 PID 所属的应用根进程名（将 Electron 等多子进程自动归并到主程序名下）。"""
        ancestry = self.get_ancestry_names(pid)
        if not ancestry:
            return f"pid:{pid}"
        return ancestry[-1]

    def match_rule(
        self,
        pid: int,
        rules: dict[str, AppRule],
        excluded_names: set[str],
        *,
        rules_version: int = 0,
    ) -> tuple[AppRule | None, str]:
        """根据 PID 与进程树匹配生效的 AppRule（带 5 秒热路径缓存，避免每包遍历进程树）。

        返回 `(命中的 AppRule 或 None, 当前进程名)`。
        """
        if pid == self.self_pid or pid <= 4:
            return None, "self"

        now = time.time()
        cache_key = (pid, rules_version)
        with self._lock:
            cached = self._pid_rule_cache.get(cache_key)
            if cached is not None and (now - cached[2]) < 5.0:
                return cached[0], cached[1]

        ancestry = self.get_ancestry_names(pid)
        if not ancestry:
            return None, f"pid:{pid}"

        current_name = ancestry[0]
        matched: AppRule | None = None
        # 如果自身在安全排除名单内，绝对禁止拦截
        if current_name not in excluded_names:
            direct_rule = rules.get(current_name)
            if direct_rule is not None:
                matched = direct_rule
            else:
                # 沿父进程树向上查找开启了 include_children=True 的规则
                for ancestor_name in ancestry[1:]:
                    if ancestor_name in excluded_names:
                        continue
                    parent_rule = rules.get(ancestor_name)
                    if parent_rule is not None and parent_rule.include_children:
                        matched = parent_rule
                        break

        with self._lock:
            if len(self._pid_rule_cache) > 2048:
                self._pid_rule_cache.clear()
            self._pid_rule_cache[cache_key] = (matched, current_name, now)
        return matched, current_name

    def clear_rule_cache(self) -> None:
        with self._lock:
            self._pid_rule_cache.clear()

    def register_socket(self, protocol: str, local_port: int, pid: int) -> None:
        """记录由 WinDivert SOCKET 层或快照捕获的 `(协议, 本地端口) -> PID` 映射。"""
        if local_port <= 0 or pid <= 0:
            return
        key = (protocol.upper(), local_port)
        with self._lock:
            self._socket_map[key] = SocketOwner(pid=pid, updated_at=time.time())

    def unregister_socket(self, protocol: str, local_port: int) -> None:
        key = (protocol.upper(), local_port)
        with self._lock:
            self._socket_map.pop(key, None)

    def lookup_pid_by_local_port(
        self,
        protocol: str,
        local_port: int,
        *,
        allow_fallback_scan: bool = True,
    ) -> int | None:
        """在拦截器收到数据包时，根据 `(TCP/UDP, 源端口)` 毫秒级反查所属 PID。"""
        key = (protocol.upper(), local_port)
        now = time.time()
        with self._lock:
            owner = self._socket_map.get(key)
            if owner is not None and (now - owner.updated_at) < self._socket_ttl:
                return owner.pid

        if not allow_fallback_scan:
            return None

        # 兜底：若该连接在启动 SmartTun 前就已建立，从操作系统连接表补查一次
        self.refresh_from_psutil()
        with self._lock:
            owner = self._socket_map.get(key)
            return owner.pid if owner is not None else None

    def refresh_from_psutil(self, *, min_interval: float = 2.0) -> int:
        """从系统当前活动连接表刷新一次 `(协议, 本地端口) -> PID` 缓存（带冷却保护，绝不阻塞热路径）。"""
        now = time.time()
        with self._lock:
            if self._refresh_in_progress or (now - self._last_psutil_refresh) < min_interval:
                return 0
            self._refresh_in_progress = True

        count = 0
        try:
            conns = psutil.net_connections(kind="inet4")
            done_at = time.time()
            with self._lock:
                for c in conns:
                    if not c.pid or not c.laddr:
                        continue
                    proto = "TCP" if c.type.name == "SOCK_STREAM" else "UDP"
                    self._socket_map[(proto, c.laddr.port)] = SocketOwner(
                        pid=c.pid, updated_at=done_at
                    )
                    count += 1
                self._last_psutil_refresh = done_at
        except (psutil.AccessDenied, OSError):
            with self._lock:
                self._last_psutil_refresh = time.time()
            return 0
        finally:
            with self._lock:
                self._refresh_in_progress = False
        return count

    def prune_stale(self) -> None:
        now = time.time()
        with self._lock:
            stale_sockets = [
                k for k, v in self._socket_map.items() if (now - v.updated_at) > self._socket_ttl
            ]
            for k in stale_sockets:
                del self._socket_map[k]
            stale_procs = [
                pid for pid, meta in self._proc_cache.items() if (now - meta.fetched_at) > 60.0
            ]
            for pid in stale_procs:
                del self._proc_cache[pid]
