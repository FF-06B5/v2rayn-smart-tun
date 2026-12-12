"""M2 集成测试：本地 Mock SOCKS5 服务器验证 AsyncTcpRelay（域名直传）、AsyncDnsProxy 与 SOCKS5 UDP 编解码。"""

from __future__ import annotations

import asyncio
import socket
import struct

import pytest

from smarttun.interceptor.nat import DnsDomainCache, NatEntry, NatTable
from smarttun.interceptor.packet import parse_ipv4_transport
from smarttun.interceptor.relays import AsyncDnsProxy, AsyncTcpRelay, UpstreamConfig
from smarttun.interceptor.socks5 import (
    decode_socks5_udp_datagram,
    encode_socks5_udp_datagram,
    open_tcp_tunnel,
    probe_socks5_upstream,
)
from smarttun.models import AppPolicy


def _make_dns_query(domain: str) -> bytes:
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def _make_dns_reply(query: bytes, ip_str: str) -> bytes:
    txid = query[:2]
    question = query[12:]
    header = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
    answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 120, 4) + socket.inet_aton(ip_str)
    return header + question + answer


class MockSocks5Server:
    """进程内迷你 SOCKS5 服务端：记录客户端请求的 target_host 并回显数据或模拟 TCP DNS。"""

    def __init__(self) -> None:
        self.requested_targets: list[tuple[str, int]] = []
        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        assert self._server.sockets
        self.port = int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            ver, nmethods = await reader.readexactly(2)
            assert ver == 0x05
            await reader.readexactly(nmethods)
            writer.write(b"\x05\x00")
            await writer.drain()

            ver, cmd, _rsv, atyp = await reader.readexactly(4)
            assert ver == 0x05 and cmd == 0x01
            if atyp == 0x01:
                host = socket.inet_ntoa(await reader.readexactly(4))
            elif atyp == 0x03:
                ln = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(ln)).decode("utf-8")
            else:
                host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
            port = struct.unpack("!H", await reader.readexactly(2))[0]
            self.requested_targets.append((host, port))

            # 回复成功
            writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            await writer.drain()

            # 若目标是 53 端口，则按 RFC 1035 TCP DNS 返回固定模拟 IP 203.0.113.9
            if port == 53:
                qlen = struct.unpack("!H", await reader.readexactly(2))[0]
                qwire = await reader.readexactly(qlen)
                rwire = _make_dns_reply(qwire, "203.0.113.9")
                writer.write(struct.pack("!H", len(rwire)) + rwire)
                await writer.drain()
                return

            # 否则回显收到的所有数据
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                writer.write(b"ECHO:" + data)
                await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


@pytest.mark.asyncio
async def test_tcp_relay_uses_dns_cache_domain_and_pipes_bytes() -> None:
    mock_socks = MockSocks5Server()
    await mock_socks.start()

    nat = NatTable()
    dns_cache = DnsDomainCache()
    dns_cache.record("203.0.113.9", "api.demo-overseas.test", ttl=300)

    relay = AsyncTcpRelay(
        nat_table=nat,
        dns_cache=dns_cache,
        upstream=UpstreamConfig(host="127.0.0.1", port=mock_socks.port),
        bind_host="127.0.0.1",
        bind_port=0,
    )
    relay_port = await relay.start()

    try:
        # 模拟本地 App 经反射连接到 AsyncTcpRelay：先建立 socket 拿源端口并登记到 NatTable
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        app_port = sock.getsockname()[1]
        nat.put(
            NatEntry(
                app_local_ip="127.0.0.1",
                app_local_port=app_port,
                orig_dst_ip="203.0.113.9",
                orig_dst_port=443,
                pid=4321,
                exe_name="demo.exe",
                policy=AppPolicy.SMART_PROXY,
            )
        )
        sock.setblocking(False)
        loop = asyncio.get_running_loop()
        await loop.sock_connect(sock, ("127.0.0.1", relay_port))
        reader, writer = await asyncio.open_connection(sock=sock)

        writer.write(b"ping-smarttun")
        await writer.drain()
        resp = await asyncio.wait_for(reader.read(64), timeout=3.0)
        assert resp == b"ECHO:ping-smarttun"
        # 验证 AsyncTcpRelay 自动从 DNS 缓存取出了真实域名传给 SOCKS5（而非裸 IP）
        assert mock_socks.requested_targets == [("api.demo-overseas.test", 443)]

        writer.close()
        await writer.wait_closed()
    finally:
        await relay.stop()
        await mock_socks.stop()


@pytest.mark.asyncio
async def test_dns_proxy_resolves_over_socks5_and_injects_reply() -> None:
    mock_socks = MockSocks5Server()
    await mock_socks.start()

    dns_cache = DnsDomainCache()
    injected: list[tuple[bytearray, int, int]] = []

    dns_proxy = AsyncDnsProxy(
        dns_cache=dns_cache,
        upstream=UpstreamConfig(host="127.0.0.1", port=mock_socks.port, remote_dns_server="1.1.1.1"),
        inject_inbound=lambda pkt, if_idx, sub: injected.append((pkt, if_idx, sub)),
    )

    try:
        query = _make_dns_query("service.global.example")
        await dns_proxy.handle_dns_query(
            orig_dns_ip="223.5.5.5",
            orig_dns_port=53,
            app_local_ip="192.168.1.50",
            app_src_port=55555,
            wire_query=query,
            if_idx=7,
            sub_if_idx=0,
            pid=1111,
            exe_name="demo.exe",
            policy=AppPolicy.FORCE_PROXY,
        )

        # 验证已向 1.1.1.1:53 走 SOCKS5 发起查询、写入反向缓存、并构造入站 UDP 回包
        assert mock_socks.requested_targets == [("1.1.1.1", 53)]
        assert dns_cache.lookup("203.0.113.9") == "service.global.example"
        assert len(injected) == 1
        pkt, if_idx, _ = injected[0]
        assert if_idx == 7
        parsed = parse_ipv4_transport(pkt)
        assert parsed is not None
        assert parsed.src_ip == "223.5.5.5"
        assert parsed.src_port == 53
        assert parsed.dst_ip == "192.168.1.50"
        assert parsed.dst_port == 55555
    finally:
        await mock_socks.stop()


@pytest.mark.asyncio
async def test_socks5_direct_tcp_and_udp_frame_codec() -> None:
    mock_socks = MockSocks5Server()
    await mock_socks.start()
    try:
        reader, writer = await open_tcp_tunnel("127.0.0.1", mock_socks.port, "1.1.1.1", 80)
        writer.write(b"abc")
        await writer.drain()
        assert await reader.read(16) == b"ECHO:abc"
        writer.close()
        await writer.wait_closed()
    finally:
        await mock_socks.stop()

    frame = encode_socks5_udp_datagram("8.8.8.8", 443, b"udp-payload")
    decoded = decode_socks5_udp_datagram(frame)
    assert decoded == ("8.8.8.8", 443, b"udp-payload")


@pytest.mark.asyncio
async def test_tcp_relay_falls_back_to_ephemeral_port_when_busy() -> None:
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    busy_port = blocker.getsockname()[1]

    relay = AsyncTcpRelay(
        nat_table=NatTable(),
        dns_cache=DnsDomainCache(),
        upstream=UpstreamConfig(host="127.0.0.1", port=10808),
        bind_host="127.0.0.1",
        bind_port=busy_port,
    )
    try:
        actual = await relay.start()
        assert actual != busy_port
        assert actual > 0
    finally:
        await relay.stop()
        blocker.close()


@pytest.mark.asyncio
async def test_probe_socks5_upstream_detects_online_and_offline() -> None:
    mock_socks = MockSocks5Server()
    await mock_socks.start()
    try:
        ready, latency = await asyncio.to_thread(probe_socks5_upstream, "127.0.0.1", mock_socks.port)
        assert ready is True
        assert latency is not None and latency >= 0.0
    finally:
        port = mock_socks.port
        await mock_socks.stop()

    # 关闭后再次探测应准确识别为未上线
    ready_after, latency_after = await asyncio.to_thread(
        probe_socks5_upstream, "127.0.0.1", port, timeout=0.4
    )
    assert ready_after is False
    assert latency_after is None
