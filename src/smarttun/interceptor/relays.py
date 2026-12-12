"""本地异步透明中继器：TCP 透明代理、DNS-over-SOCKS5 代理与可选 UDP Associate 代理。"""

from __future__ import annotations

import asyncio
import ipaddress
import time
from collections.abc import Callable
from dataclasses import dataclass

from smarttun.interceptor.nat import DnsDomainCache, NatEntry, NatTable
from smarttun.interceptor.packet import (
    build_ipv4_udp_packet,
    extract_dns_a_records,
    extract_tls_sni,
    parse_dns_query_name,
)
from smarttun.interceptor.socks5 import (
    Socks5UdpSession,
    dns_query_over_socks5_tcp,
    open_tcp_tunnel,
)
from smarttun.models import AppPolicy, FlowEvent

InboundInjector = Callable[[bytearray, int, int], None]
FlowEventCallback = Callable[[FlowEvent], None]
ByteCounterCallback = Callable[[int, int], None]
AppByteCounterCallback = Callable[[str, int], None]


@dataclass(slots=True)
class UpstreamConfig:
    host: str = "127.0.0.1"
    port: int = 10808
    force_proxy_port: int | None = None
    username: str | None = None
    password: str | None = None
    remote_dns_server: str = "1.1.1.1"
    remote_dns_port: int = 53

    def port_for_policy(self, policy: AppPolicy) -> int:
        if policy == AppPolicy.FORCE_PROXY and self.force_proxy_port:
            return self.force_proxy_port
        return self.port


class AsyncTcpRelay:
    """接收 WinDivert 反射过来的单进程 TCP 连接，并通过 SOCKS5 透传至 v2rayN。"""

    def __init__(
        self,
        nat_table: NatTable,
        dns_cache: DnsDomainCache,
        upstream: UpstreamConfig,
        *,
        bind_host: str = "0.0.0.0",
        bind_port: int = 17891,
        on_flow: FlowEventCallback | None = None,
        on_bytes: ByteCounterCallback | None = None,
        on_app_bytes: AppByteCounterCallback | None = None,
    ) -> None:
        self.nat_table = nat_table
        self.dns_cache = dns_cache
        self.upstream = upstream
        self.bind_host = bind_host
        self.bind_port = bind_port
        self.on_flow = on_flow
        self.on_bytes = on_bytes
        self.on_app_bytes = on_app_bytes
        self._server: asyncio.AbstractServer | None = None
        self.actual_port: int = bind_port

    async def start(self) -> int:
        try:
            self._server = await asyncio.start_server(
                self._handle_client,
                host=self.bind_host,
                port=self.bind_port,
            )
        except OSError:
            # 若默认中继端口（如 17891）被其他软件占用或落在 Windows Hyper-V 保留段，
            # 自动回退到 port=0 让操作系统分配空闲端口（仅进程内部使用，不影响用户）
            if self.bind_port == 0:
                raise
            self._server = await asyncio.start_server(
                self._handle_client,
                host=self.bind_host,
                port=0,
            )
        sockets = self._server.sockets
        if sockets:
            self.actual_port = int(sockets[0].getsockname()[1])
        return self.actual_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        peer = client_writer.get_extra_info("peername")
        if not peer:
            client_writer.close()
            return
        peer_ip = str(peer[0])
        app_local_port = int(peer[1])
        entry: NatEntry | None = self.nat_table.get(app_local_port)
        if entry is None:
            client_writer.close()
            return
        # 纵深防御：核验反射连接对端 IP 与本机网卡 IP（防止局域网其他主机碰巧同源端口接入中继）
        sock = client_writer.get_extra_info("sockname")
        sock_ip = str(sock[0]) if sock else ""
        if peer_ip not in (entry.orig_dst_ip, "127.0.0.1") or (
            sock_ip and sock_ip not in (entry.app_local_ip, "127.0.0.1")
        ):
            client_writer.close()
            return

        # 1. 优先从 DNS 反向缓存拿域名；若没有，则短暂偷看首包尝试提取 TLS SNI
        domain = self.dns_cache.lookup(entry.orig_dst_ip)
        first_chunk = b""
        if domain is None:
            try:
                first_chunk = await asyncio.wait_for(client_reader.read(4096), timeout=0.12)
                if first_chunk:
                    domain = extract_tls_sni(first_chunk)
            except TimeoutError:
                first_chunk = b""
            except Exception:
                client_writer.close()
                return

        target_host = domain if domain else entry.orig_dst_ip
        upstream_port = self.upstream.port_for_policy(entry.policy)
        rule_key = (entry.rule_exe_name or entry.exe_name).lower()

        if self.on_flow is not None:
            self.on_flow(
                FlowEvent(
                    timestamp=time.time(),
                    action="tcp_proxy",
                    exe_name=rule_key,
                    pid=entry.pid,
                    target=f"{entry.orig_dst_ip}:{entry.orig_dst_port}",
                    domain=domain,
                    policy=entry.policy.value,
                )
            )

        up_writer: asyncio.StreamWriter | None = None
        try:
            up_reader, up_writer = await open_tcp_tunnel(
                self.upstream.host,
                upstream_port,
                target_host,
                entry.orig_dst_port,
                username=self.upstream.username,
                password=self.upstream.password,
                timeout=10.0,
            )
            if first_chunk:
                up_writer.write(first_chunk)
                await up_writer.drain()
                if self.on_bytes is not None:
                    self.on_bytes(len(first_chunk), 0)
                if self.on_app_bytes is not None:
                    self.on_app_bytes(rule_key, len(first_chunk))

            await asyncio.gather(
                self._pipe(client_reader, up_writer, is_upload=True, rule_key=rule_key),
                self._pipe(up_reader, client_writer, is_upload=False, rule_key=rule_key),
                return_exceptions=True,
            )
        except Exception:
            pass
        finally:
            if up_writer is not None:
                up_writer.close()
                try:
                    await up_writer.wait_closed()
                except Exception:
                    pass
            client_writer.close()
            try:
                await client_writer.wait_closed()
            except Exception:
                pass
            # 连接结束后延迟 2 秒清理 NatTable（按对象身份比对，避免误删复用端口的新连接）
            loop = asyncio.get_running_loop()
            loop.call_later(2.0, self.nat_table.remove_if_same, app_local_port, entry)

    async def _pipe(
        self,
        src: asyncio.StreamReader,
        dst: asyncio.StreamWriter,
        *,
        is_upload: bool,
        rule_key: str,
    ) -> None:
        while True:
            chunk = await src.read(16384)
            if not chunk:
                try:
                    if dst.can_write_eof():
                        dst.write_eof()
                except Exception:
                    pass
                break
            dst.write(chunk)
            await dst.drain()
            if self.on_bytes is not None:
                if is_upload:
                    self.on_bytes(len(chunk), 0)
                else:
                    self.on_bytes(0, len(chunk))
            if self.on_app_bytes is not None:
                self.on_app_bytes(rule_key, len(chunk))


class AsyncDnsProxy:
    """拦截目标进程的 UDP 53 查询，经由 SOCKS5 TCP 安全解析并写入 `IP -> 域名` 缓存。"""

    def __init__(
        self,
        dns_cache: DnsDomainCache,
        upstream: UpstreamConfig,
        inject_inbound: InboundInjector,
        *,
        on_flow: FlowEventCallback | None = None,
    ) -> None:
        self.dns_cache = dns_cache
        self.upstream = upstream
        self.inject_inbound = inject_inbound
        self.on_flow = on_flow

    async def handle_dns_query(
        self,
        *,
        orig_dns_ip: str,
        orig_dns_port: int,
        app_local_ip: str,
        app_src_port: int,
        wire_query: bytes,
        if_idx: int,
        sub_if_idx: int,
        pid: int,
        exe_name: str,
        policy: AppPolicy,
    ) -> None:
        query_name = parse_dns_query_name(wire_query)
        try:
            resp_wire = await dns_query_over_socks5_tcp(
                self.upstream.host,
                self.upstream.port_for_policy(policy),
                wire_query,
                dns_server=self.upstream.remote_dns_server,
                dns_port=self.upstream.remote_dns_port,
                username=self.upstream.username,
                password=self.upstream.password,
                timeout=6.0,
            )
        except Exception:
            return

        domain, a_records = extract_dns_a_records(resp_wire)
        resolved_domain = domain or query_name
        if resolved_domain:
            for ip_str, ttl in a_records:
                self.dns_cache.record(ip_str, resolved_domain, ttl=ttl)

        if not resp_wire or len(resp_wire) > 65507:
            return

        reply_pkt = build_ipv4_udp_packet(
            src_ip=orig_dns_ip,
            src_port=orig_dns_port,
            dst_ip=app_local_ip,
            dst_port=app_src_port,
            payload=resp_wire,
        )
        self.inject_inbound(reply_pkt, if_idx, sub_if_idx)

        if self.on_flow is not None:
            self.on_flow(
                FlowEvent(
                    timestamp=time.time(),
                    action="dns_proxy",
                    exe_name=exe_name,
                    pid=pid,
                    target=f"{orig_dns_ip}:{orig_dns_port}",
                    domain=resolved_domain,
                    policy=policy.value,
                )
            )


class AsyncUdpRelay:
    """按需开启的 SOCKS5 UDP Associate 透明转发器（供需要纯 UDP 转发的目标进程使用）。"""

    def __init__(
        self,
        upstream: UpstreamConfig,
        inject_inbound: InboundInjector,
        *,
        on_flow: FlowEventCallback | None = None,
        max_sessions: int = 256,
    ) -> None:
        self.upstream = upstream
        self.inject_inbound = inject_inbound
        self.on_flow = on_flow
        self._max_sessions = max(16, max_sessions)
        # key: (app_local_ip, app_src_port) -> (session, recv_task)
        self._sessions: dict[tuple[str, int], tuple[Socks5UdpSession, asyncio.Task[None]]] = {}
        # 防止同一本地 UDP 端口并发首包重复打开多条 SOCKS5 UDP Associate 会话
        self._pending_opens: dict[tuple[str, int], asyncio.Task[Socks5UdpSession | None]] = {}

    async def _ensure_session(
        self,
        key: tuple[str, int],
        *,
        app_local_ip: str,
        app_src_port: int,
        orig_dst_ip: str,
        orig_dst_port: int,
        if_idx: int,
        sub_if_idx: int,
        pid: int,
        exe_name: str,
        policy: AppPolicy,
    ) -> Socks5UdpSession | None:
        existing = self._sessions.get(key)
        if existing is not None:
            return existing[0]

        pending = self._pending_opens.get(key)
        if pending is not None:
            return await pending
        if len(self._sessions) + len(self._pending_opens) >= self._max_sessions:
            return None

        async def _open_once() -> Socks5UdpSession | None:
            session = Socks5UdpSession(
                self.upstream.host,
                self.upstream.port_for_policy(policy),
                username=self.upstream.username,
                password=self.upstream.password,
            )
            try:
                await session.open()
            except Exception:
                return None
            task = asyncio.create_task(
                self._pump_replies(key, session, app_local_ip, app_src_port, if_idx, sub_if_idx)
            )
            self._sessions[key] = (session, task)
            if self.on_flow is not None:
                self.on_flow(
                    FlowEvent(
                        timestamp=time.time(),
                        action="udp_proxy",
                        exe_name=exe_name,
                        pid=pid,
                        target=f"{orig_dst_ip}:{orig_dst_port}",
                        policy=policy.value,
                    )
                )
            return session

        open_task = asyncio.create_task(_open_once())
        self._pending_opens[key] = open_task
        try:
            return await open_task
        finally:
            if self._pending_opens.get(key) is open_task:
                self._pending_opens.pop(key, None)

    async def handle_outbound_udp(
        self,
        *,
        app_local_ip: str,
        app_src_port: int,
        orig_dst_ip: str,
        orig_dst_port: int,
        payload: bytes,
        if_idx: int,
        sub_if_idx: int,
        pid: int,
        exe_name: str,
        policy: AppPolicy,
    ) -> None:
        key = (app_local_ip, app_src_port)
        session = await self._ensure_session(
            key,
            app_local_ip=app_local_ip,
            app_src_port=app_src_port,
            orig_dst_ip=orig_dst_ip,
            orig_dst_port=orig_dst_port,
            if_idx=if_idx,
            sub_if_idx=sub_if_idx,
            pid=pid,
            exe_name=exe_name,
            policy=policy,
        )
        if session is None:
            return

        try:
            session.send_datagram(orig_dst_ip, orig_dst_port, payload)
        except Exception:
            await self._close_session(key)

    async def _pump_replies(
        self,
        key: tuple[str, int],
        session: Socks5UdpSession,
        app_local_ip: str,
        app_src_port: int,
        if_idx: int,
        sub_if_idx: int,
    ) -> None:
        try:
            while True:
                res = await session.recv_datagram(timeout=60.0)
                if res is None:
                    continue
                src_ip, src_port, data = res
                # 严格验证对端为合法 IPv4 且载荷未超 IPv4 UDP 上限，防止畸形帧导致注入异常
                try:
                    ipaddress.IPv4Address(src_ip)
                except ValueError:
                    continue
                if not (0 <= src_port <= 65535) or len(data) > 65507:
                    continue
                reply = build_ipv4_udp_packet(
                    src_ip=src_ip,
                    src_port=src_port,
                    dst_ip=app_local_ip,
                    dst_port=app_src_port,
                    payload=data,
                )
                self.inject_inbound(reply, if_idx, sub_if_idx)
        except (TimeoutError, asyncio.CancelledError, OSError):
            pass
        finally:
            await self._close_session(key)

    async def _close_session(self, key: tuple[str, int]) -> None:
        entry = self._sessions.pop(key, None)
        if entry is None:
            return
        session, task = entry
        if not task.done() and task is not asyncio.current_task():
            task.cancel()
        await session.close()

    async def stop_all(self) -> None:
        keys = list(self._sessions.keys())
        for key in keys:
            await self._close_session(key)
