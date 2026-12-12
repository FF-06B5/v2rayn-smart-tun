"""纯 `asyncio` 实现 RFC 1928 / RFC 1929 SOCKS5 客户端（支持 TCP 隧道、TCP DNS 与 UDP Associate）。

为什么优先把域名用 `ATYP=0x03` 传给 v2rayN（127.0.0.1:10808）？
因为传域名而不是纯 IP 时，v2rayN/Xray 可以直接应用 `geosite` 分流规则，
并且把 DNS 解析推迟到远程代理节点端完成，彻底防止本地 DNS 污染与地区泄漏！
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import struct
import time


class Socks5Error(RuntimeError):
    """SOCKS5 协议握手或转发失败。"""


def probe_socks5_upstream(
    proxy_host: str,
    proxy_port: int,
    *,
    has_auth: bool = False,
    timeout: float = 1.0,
) -> tuple[bool, float | None]:
    """轻量零外网流量探测上游 SOCKS5（如 v2rayN 127.0.0.1:10808）是否已上线可握手。

    仅发送 3 字节 SOCKS5 问候包并验证服务端响应，不消耗任何代理流量。
    返回 `(是否连通, 本地握手延迟 ms 或 None)`。
    """
    t0 = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((proxy_host, proxy_port))
        sock.sendall(b"\x05\x02\x00\x02" if has_auth else b"\x05\x01\x00")
        resp = sock.recv(2)
        if len(resp) == 2 and resp[0] == 0x05 and resp[1] in (0x00, 0x02):
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return True, latency_ms
        return False, None
    except OSError:
        return False, None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _encode_target_address(host: str, port: int) -> bytes:
    """将目标主机与端口编码为 SOCKS5 `ATYP + DST.ADDR + DST.PORT`。"""
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        host_bytes = host.encode("idna")
        if len(host_bytes) > 255:
            raise Socks5Error(f"域名过长：{host}") from None
        return struct.pack("!BB", 0x03, len(host_bytes)) + host_bytes + struct.pack("!H", port)

    if isinstance(ip_obj, ipaddress.IPv4Address):
        return b"\x01" + ip_obj.packed + struct.pack("!H", port)
    return b"\x04" + ip_obj.packed + struct.pack("!H", port)


async def _read_socks5_reply_addr(reader: asyncio.StreamReader) -> tuple[str, int]:
    """读取 SOCKS5 响应中的 `ATYP + BND.ADDR + BND.PORT`。"""
    header = await reader.readexactly(4)
    ver, rep, _rsv, atyp = header
    if ver != 0x05:
        raise Socks5Error(f"非法 SOCKS 版本号：{ver}")
    if rep != 0x00:
        raise Socks5Error(f"SOCKS5 代理拒绝连接，错误码 REP=0x{rep:02x}")

    if atyp == 0x01:  # IPv4
        addr_raw = await reader.readexactly(4)
        bnd_addr = socket.inet_ntoa(addr_raw)
    elif atyp == 0x03:  # Domain
        length = (await reader.readexactly(1))[0]
        bnd_addr = (await reader.readexactly(length)).decode("utf-8", errors="replace")
    elif atyp == 0x04:  # IPv6
        addr_raw = await reader.readexactly(16)
        bnd_addr = socket.inet_ntop(socket.AF_INET6, addr_raw)
    else:
        raise Socks5Error(f"未知 SOCKS5 地址类型 ATYP=0x{atyp:02x}")

    bnd_port = struct.unpack("!H", await reader.readexactly(2))[0]
    return bnd_addr, bnd_port


async def _socks5_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    username: str | None = None,
    password: str | None = None,
) -> None:
    """完成 SOCKS5 认证协商。"""
    if username is not None and password is not None:
        writer.write(b"\x05\x02\x00\x02")
    else:
        writer.write(b"\x05\x01\x00")
    await writer.drain()

    ver, method = await reader.readexactly(2)
    if ver != 0x05:
        raise Socks5Error(f"上游代理不是 SOCKS5 协议 (ver={ver})")

    if method == 0x00:
        return
    if method == 0x02 and username is not None and password is not None:
        u_bytes = username.encode("utf-8")
        p_bytes = password.encode("utf-8")
        if len(u_bytes) > 255 or len(p_bytes) > 255:
            raise Socks5Error("SOCKS5 用户名或密码超过 RFC 1929 255 字节上限")
        writer.write(
            struct.pack("!BB", 0x01, len(u_bytes))
            + u_bytes
            + struct.pack("!B", len(p_bytes))
            + p_bytes
        )
        await writer.drain()
        auth_ver, status = await reader.readexactly(2)
        if auth_ver != 0x01 or status != 0x00:
            raise Socks5Error("SOCKS5 用户名/密码认证失败")
        return
    raise Socks5Error(f"上游代理要求不支持的认证方式：0x{method:02x}")


async def open_tcp_tunnel(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    *,
    username: str | None = None,
    password: str | None = None,
    timeout: float = 10.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """通过上游 SOCKS5 代理建立到 `target_host:target_port` 的 TCP 隧道。"""
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(proxy_host, proxy_port),
        timeout=timeout,
    )
    try:
        await asyncio.wait_for(
            _socks5_handshake(reader, writer, username=username, password=password),
            timeout=timeout,
        )
        req = b"\x05\x01\x00" + _encode_target_address(target_host, target_port)
        writer.write(req)
        await writer.drain()
        await asyncio.wait_for(_read_socks5_reply_addr(reader), timeout=timeout)
        return reader, writer
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise


async def dns_query_over_socks5_tcp(
    proxy_host: str,
    proxy_port: int,
    wire_query: bytes,
    *,
    dns_server: str = "1.1.1.1",
    dns_port: int = 53,
    username: str | None = None,
    password: str | None = None,
    timeout: float = 6.0,
) -> bytes:
    """经由上游 SOCKS5 TCP 隧道向远程 DNS 发起 RFC 1035 TCP DNS 查询（彻底防 DNS 泄漏）。"""
    reader, writer = await open_tcp_tunnel(
        proxy_host,
        proxy_port,
        dns_server,
        dns_port,
        username=username,
        password=password,
        timeout=timeout,
    )
    try:
        # RFC 1035 TCP DNS 帧格式：前 2 字节大端无符号长度 + 原始 DNS 载荷
        writer.write(struct.pack("!H", len(wire_query)) + wire_query)
        await writer.drain()
        resp_len_raw = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        resp_len = struct.unpack("!H", resp_len_raw)[0]
        if resp_len == 0 or resp_len > 65535:
            raise Socks5Error(f"非法 TCP DNS 响应长度：{resp_len}")
        return await asyncio.wait_for(reader.readexactly(resp_len), timeout=timeout)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


def encode_socks5_udp_datagram(dst_ip: str, dst_port: int, payload: bytes) -> bytes:
    """封装 RFC 1928 SOCKS5 UDP 请求数据报头：`RSV(2) + FRAG(1) + ATYP + DST.ADDR + DST.PORT + DATA`。"""
    return b"\x00\x00\x00" + _encode_target_address(dst_ip, dst_port) + payload


def decode_socks5_udp_datagram(packet: bytes) -> tuple[str, int, bytes] | None:
    """解包 RFC 1928 SOCKS5 UDP 响应数据报，返回 `(src_ip, src_port, payload)`。"""
    if len(packet) < 10 or packet[2] != 0x00:
        return None
    atyp = packet[3]
    if atyp == 0x01:
        if len(packet) < 10:
            return None
        src_ip = socket.inet_ntoa(packet[4:8])
        src_port = struct.unpack_from("!H", packet, 8)[0]
        return src_ip, src_port, packet[10:]
    if atyp == 0x03:
        length = packet[4]
        if len(packet) < 7 + length:
            return None
        src_host = packet[5 : 5 + length].decode("utf-8", errors="replace")
        src_port = struct.unpack_from("!H", packet, 5 + length)[0]
        return src_host, src_port, packet[7 + length :]
    if atyp == 0x04:
        if len(packet) < 22:
            return None
        src_ip = socket.inet_ntop(socket.AF_INET6, packet[4:20])
        src_port = struct.unpack_from("!H", packet, 20)[0]
        return src_ip, src_port, packet[22:]
    return None


class Socks5UdpSession:
    """面向单个客户端本地 UDP 端口的 SOCKS5 UDP Associate 会话。"""

    def __init__(
        self,
        proxy_host: str,
        proxy_port: int,
        *,
        username: str | None = None,
        password: str | None = None,
    ) -> None:
        self.proxy_host = proxy_host
        self.proxy_port = proxy_port
        self.username = username
        self.password = password
        self._ctrl_reader: asyncio.StreamReader | None = None
        self._ctrl_writer: asyncio.StreamWriter | None = None
        self._udp_sock: socket.socket | None = None
        self.relay_addr: tuple[str, int] | None = None

    async def open(self, timeout: float = 8.0) -> tuple[str, int]:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.proxy_host, self.proxy_port),
            timeout=timeout,
        )
        try:
            await asyncio.wait_for(
                _socks5_handshake(reader, writer, username=self.username, password=self.password),
                timeout=timeout,
            )
            # CMD=0x03 (UDP ASSOCIATE), DST=0.0.0.0:0
            writer.write(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            bnd_addr, bnd_port = await asyncio.wait_for(
                _read_socks5_reply_addr(reader), timeout=timeout
            )
        except Exception:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            raise

        # RFC 1928 常见实践：若服务端返回 0.0.0.0，则用代理主机 IP 替代
        if bnd_addr in ("0.0.0.0", "::"):
            bnd_addr = self.proxy_host
        if bnd_port <= 0 or bnd_port > 65535:
            writer.close()
            raise Socks5Error(f"SOCKS5 UDP 中继返回非法端口：{bnd_port}")

        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.setblocking(False)
        # 安全加固：本机代理只绑 127.0.0.1，且强制 connect 到唯一中继端点，
        # 由内核丢弃一切非上游代理发来的伪造 UDP 数据报（防局域网包注入）
        bind_ip = "127.0.0.1" if bnd_addr in ("127.0.0.1", "localhost") else "0.0.0.0"
        udp_sock.bind((bind_ip, 0))
        udp_sock.connect((bnd_addr, bnd_port))

        self._ctrl_reader = reader
        self._ctrl_writer = writer
        self._udp_sock = udp_sock
        self.relay_addr = (bnd_addr, bnd_port)
        return self.relay_addr

    def send_datagram(self, dst_ip: str, dst_port: int, payload: bytes) -> None:
        if self._udp_sock is None or self.relay_addr is None:
            raise Socks5Error("SOCKS5 UDP 会话尚未建立")
        frame = encode_socks5_udp_datagram(dst_ip, dst_port, payload)
        self._udp_sock.send(frame)

    async def recv_datagram(self, timeout: float = 30.0) -> tuple[str, int, bytes] | None:
        if self._udp_sock is None:
            return None
        loop = asyncio.get_running_loop()
        data = await asyncio.wait_for(loop.sock_recv(self._udp_sock, 65535), timeout=timeout)
        return decode_socks5_udp_datagram(data)

    async def close(self) -> None:
        if self._udp_sock is not None:
            try:
                self._udp_sock.close()
            except Exception:
                pass
            self._udp_sock = None
        if self._ctrl_writer is not None:
            self._ctrl_writer.close()
            try:
                await self._ctrl_writer.wait_closed()
            except Exception:
                pass
            self._ctrl_writer = None
            self._ctrl_reader = None
