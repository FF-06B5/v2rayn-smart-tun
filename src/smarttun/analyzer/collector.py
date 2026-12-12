"""双模式网络连接采集器：
1. `WinDivertSocketCollector`（管理员模式首选）：监听内核 `WINDIVERT_LAYER_SOCKET` 事件，
   毫秒级捕获所有新建连接（含短连接）及精确 `ProcessId`，同时实时喂给 `ProcessTracker`！
2. `PsutilPollingCollector`（非管理员模式优雅降级）：通过 `psutil.net_connections` 轮询，
   让普通权限用户也能立即运行 `smarttun doctor` 体检软件。
"""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Callable

import psutil

from smarttun.analyzer.process_tracker import ProcessTracker
from smarttun.models import SocketObservation

ObservationCallback = Callable[[SocketObservation], None]


class BaseSocketCollector:
    """采集器统一抽象接口。"""

    mode_name: str = "base"

    def start(self) -> None:  # pragma: no cover
        raise NotImplementedError

    def stop(self) -> None:  # pragma: no cover
        raise NotImplementedError


class PsutilPollingCollector(BaseSocketCollector):
    """无需管理员权限的 `psutil` 轮询采集器。"""

    mode_name = "psutil_polling"

    def __init__(
        self,
        tracker: ProcessTracker,
        on_observation: ObservationCallback,
        *,
        poll_interval: float = 0.25,
        target_exe_filter: str | None = None,
    ) -> None:
        self.tracker = tracker
        self.on_observation = on_observation
        self.poll_interval = poll_interval
        self.target_exe_filter = target_exe_filter.lower() if target_exe_filter else None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        # 记录已见过的连接签名，避免同一长连接每 250ms 重复上报
        self._seen_flows: dict[tuple[int, str, int, str, int], float] = {}

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop, name="smarttun-psutil-collector", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def poll_once(self) -> list[SocketObservation]:
        """执行单次系统连接快照采集（也便于单元测试直接调用）。"""
        observations: list[SocketObservation] = []
        now = time.time()
        try:
            conns = psutil.net_connections(kind="inet4")
        except (psutil.AccessDenied, OSError):
            return observations

        for c in conns:
            pid = c.pid
            if not pid or pid <= 4 or not c.laddr:
                continue

            proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            local_ip, local_port = c.laddr.ip, c.laddr.port
            self.tracker.register_socket(proto, local_port, pid)

            if not c.raddr:
                continue
            remote_ip, remote_port = c.raddr.ip, c.raddr.port
            if remote_port == 0:
                continue

            meta = self.tracker.get_process_meta(pid)
            if meta is None:
                continue
            root_name = self.tracker.resolve_root_process_name(pid)
            if self.target_exe_filter and (
                self.target_exe_filter not in meta.name
                and self.target_exe_filter not in root_name
            ):
                continue

            flow_key = (pid, proto, local_port, remote_ip, remote_port)
            last_seen = self._seen_flows.get(flow_key)
            status = getattr(c, "status", "") or ""
            # 若同一连接停留于 SYN_SENT 超过 2 秒，作为异常事件再次上报
            if last_seen is not None:
                if status == "SYN_SENT" and (now - last_seen) >= 2.0:
                    self._seen_flows[flow_key] = now
                    ev_type = "anomaly"
                else:
                    continue
            else:
                self._seen_flows[flow_key] = now
                ev_type = "anomaly" if status == "SYN_SENT" else "snapshot"

            obs = SocketObservation(
                timestamp=now,
                pid=pid,
                process_name=meta.name,
                exe_path=meta.exe_path,
                root_process_name=root_name,
                protocol=proto,
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                status=status,
                event_type=ev_type,
            )
            observations.append(obs)
            self.on_observation(obs)

        # 清理 60 秒前的旧去重项
        if len(self._seen_flows) > 4096:
            cutoff = now - 60.0
            self._seen_flows = {k: v for k, v in self._seen_flows.items() if v >= cutoff}
        return observations

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            self.poll_once()
            self._stop_event.wait(self.poll_interval)


class WinDivertSocketCollector(BaseSocketCollector):
    """基于 WinDivert 2.2 `WINDIVERT_LAYER_SOCKET` 的内核事件采集器。

    优势：
    - 毫秒级捕获每一次 `CONNECT` / `BIND` / `CLOSE`，绝不漏掉 20ms 就结束的短连接；
    - 与 M2 拦截引擎共享同一个 `ProcessTracker`，在 TCP SYN 到达 `NETWORK` 层之前
      就已经登记好 `(proto, local_port) -> PID`！
    """

    mode_name = "windivert_socket"

    def __init__(
        self,
        tracker: ProcessTracker,
        on_observation: ObservationCallback,
        *,
        dll_path: str | None = None,
        target_exe_filter: str | None = None,
    ) -> None:
        self.tracker = tracker
        self.on_observation = on_observation
        self.dll_path = dll_path
        self.target_exe_filter = target_exe_filter.lower() if target_exe_filter else None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._handle = None
        self._wd = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        from smarttun.interceptor.windivert_ffi import (
            WINDIVERT_FLAG_RECV_ONLY,
            WINDIVERT_FLAG_SNIFF,
            WINDIVERT_LAYER_SOCKET,
            WinDivertDLL,
        )

        self._wd = WinDivertDLL(self.dll_path)
        # 仅监听 IPv4 的 TCP / UDP socket 生命周期事件（只读嗅探，不阻断任何连接）
        self._handle = self._wd.open(
            "not ipv6 and (tcp or udp)",
            layer=WINDIVERT_LAYER_SOCKET,
            priority=100,
            flags=WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
        )
        # 启动前先同步一次存量连接，避免漏掉开启前就已建立的长连接
        self.tracker.refresh_from_psutil()
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop, name="smarttun-windivert-socket", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._wd is not None and self._handle is not None:
            try:
                self._wd.shutdown(self._handle)
                self._wd.close(self._handle)
            except Exception:
                pass
            self._handle = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _run_loop(self) -> None:
        from smarttun.interceptor.windivert_ffi import (
            WINDIVERT_EVENT_SOCKET_BIND,
            WINDIVERT_EVENT_SOCKET_CLOSE,
            WINDIVERT_EVENT_SOCKET_CONNECT,
            ipv4_words_to_str,
        )

        assert self._wd is not None and self._handle is not None
        while not self._stop_event.is_set():
            event_res = self._wd.recv_socket_event(self._handle)
            if event_res is None:
                if self._stop_event.is_set():
                    break
                continue

            event_type, sock = event_res
            proto_num = sock.Protocol
            if proto_num == 6:
                proto = "TCP"
            elif proto_num == 17:
                proto = "UDP"
            else:
                continue

            pid = int(sock.ProcessId)
            local_port = int(sock.LocalPort)
            remote_port = int(sock.RemotePort)

            if event_type == WINDIVERT_EVENT_SOCKET_CLOSE:
                self.tracker.unregister_socket(proto, local_port)
                continue

            if pid <= 4 or pid == self.tracker.self_pid:
                continue

            if local_port > 0:
                self.tracker.register_socket(proto, local_port, pid)

            if event_type not in (WINDIVERT_EVENT_SOCKET_CONNECT, WINDIVERT_EVENT_SOCKET_BIND):
                continue

            remote_ip = ipv4_words_to_str(sock.RemoteAddr)
            if remote_port == 0 or remote_ip in ("0.0.0.0", ""):
                continue

            meta = self.tracker.get_process_meta(pid)
            if meta is None:
                continue
            root_name = self.tracker.resolve_root_process_name(pid)
            if self.target_exe_filter and (
                self.target_exe_filter not in meta.name
                and self.target_exe_filter not in root_name
            ):
                continue

            obs = SocketObservation(
                timestamp=time.time(),
                pid=pid,
                process_name=meta.name,
                exe_path=meta.exe_path,
                root_process_name=root_name,
                protocol=proto,
                local_ip=ipv4_words_to_str(sock.LocalAddr),
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                status="CONNECT" if event_type == WINDIVERT_EVENT_SOCKET_CONNECT else "BIND",
                event_type="connect" if event_type == WINDIVERT_EVENT_SOCKET_CONNECT else "bind",
            )
            self.on_observation(obs)
