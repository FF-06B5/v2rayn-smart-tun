"""连接跟踪表（NAT Table）与 DNS `IP -> 域名` 反向缓存。

当 WinDivert 将目标进程的 TCP 流量反射到本地中继端口后，
本地 `AsyncTcpRelay` 会通过客户端源端口查 `NatTable`，精确找回“原本想去哪儿”，
再查 `DnsDomainCache` 把真实域名传给 v2rayN！
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from smarttun.models import AppPolicy


@dataclass(slots=True)
class NatEntry:
    app_local_ip: str
    app_local_port: int
    orig_dst_ip: str
    orig_dst_port: int
    pid: int
    exe_name: str
    policy: AppPolicy
    rule_exe_name: str = ""
    if_idx: int = 0
    sub_if_idx: int = 0
    created_at: float = 0.0
    last_active: float = 0.0


class NatTable:
    """线程安全的 TCP 反射 NAT 状态表，按 `app_local_port` 索引。"""

    def __init__(self, idle_ttl: float = 300.0, max_entries: int = 4096) -> None:
        self._lock = threading.RLock()
        self._idle_ttl = idle_ttl
        self._max_entries = max(64, max_entries)
        self._entries: dict[int, NatEntry] = {}

    def put(self, entry: NatEntry) -> None:
        now = time.time()
        entry.created_at = entry.created_at or now
        entry.last_active = now
        with self._lock:
            if len(self._entries) >= self._max_entries and entry.app_local_port not in self._entries:
                self._prune_locked(now)
                if len(self._entries) >= self._max_entries:
                    # 淘汰最久未活跃的一批条目，防止异常进程 SYN 洪泛耗尽内存
                    oldest = sorted(
                        self._entries.items(), key=lambda kv: kv[1].last_active
                    )[: max(1, self._max_entries // 4)]
                    for port, _ in oldest:
                        del self._entries[port]
            self._entries[entry.app_local_port] = entry

    def get(self, app_local_port: int, *, touch: bool = True) -> NatEntry | None:
        with self._lock:
            entry = self._entries.get(app_local_port)
            if entry is not None and touch:
                entry.last_active = time.time()
            return entry

    def remove(self, app_local_port: int) -> None:
        with self._lock:
            self._entries.pop(app_local_port, None)

    def remove_if_same(self, app_local_port: int, expected: NatEntry) -> bool:
        """仅当表项仍是同一连接实例时才删除，防止延迟清理误删已被操作系统复用的新连接端口。"""
        with self._lock:
            current = self._entries.get(app_local_port)
            if current is expected:
                del self._entries[app_local_port]
                return True
            return False

    def active_count(self) -> int:
        with self._lock:
            return len(self._entries)

    def active_count_by_rule(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        with self._lock:
            for entry in self._entries.values():
                key = (entry.rule_exe_name or entry.exe_name).lower()
                counts[key] = counts.get(key, 0) + 1
        return counts

    def _prune_locked(self, now: float) -> int:
        expired = [
            port
            for port, entry in self._entries.items()
            if (now - entry.last_active) > self._idle_ttl
        ]
        for port in expired:
            del self._entries[port]
        return len(expired)

    def prune_expired(self) -> int:
        with self._lock:
            return self._prune_locked(time.time())


class DnsDomainCache:
    """线程安全的 `IPv4 -> 域名` 反向缓存（由本地 DNS 代理自动写入）。"""

    def __init__(self, max_entries: int = 4096) -> None:
        self._lock = threading.RLock()
        self._max_entries = max_entries
        self._map: dict[str, tuple[str, float]] = {}

    def record(self, ip: str, domain: str, ttl: int = 300) -> None:
        if not ip or not domain:
            return
        expire_at = time.time() + max(30, min(ttl, 3600))
        with self._lock:
            if len(self._map) >= self._max_entries:
                self._prune_locked()
            self._map[ip] = (domain.lower().rstrip("."), expire_at)

    def lookup(self, ip: str) -> str | None:
        now = time.time()
        with self._lock:
            item = self._map.get(ip)
            if item is None:
                return None
            domain, expire_at = item
            if now > expire_at:
                self._map.pop(ip, None)
                return None
            return domain

    def _prune_locked(self) -> None:
        now = time.time()
        expired = [ip for ip, (_, exp) in self._map.items() if now > exp]
        for ip in expired:
            del self._map[ip]
        # 若仍过满，删除最早的一半
        if len(self._map) >= self._max_entries:
            drop_keys = list(self._map.keys())[: self._max_entries // 2]
            for k in drop_keys:
                del self._map[k]
