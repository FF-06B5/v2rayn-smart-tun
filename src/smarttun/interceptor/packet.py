"""纯 Python IPv4 / TCP / UDP 报文解析改写、校验和计算、TLS SNI 提取与 DNS 报文编解码。

这一模块不依赖任何 Windows 驱动，可以在任意环境下进行 100% 单元测试，
同时也是理解网络分层（IPv4 头、TCP/UDP 头、校验和、DNS、TLS 握手）最好的教学范本。
"""

from __future__ import annotations

import re
import socket
import struct
from dataclasses import dataclass

PROTO_TCP = 6
PROTO_UDP = 17
_SAFE_DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")


@dataclass(slots=True)
class ParsedIPv4Packet:
    """解析后的 IPv4 + TCP/UDP 报文关键字段（偏移均以字节计）。"""

    ihl: int
    total_len: int
    protocol: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    tcp_flags: int = 0
    payload_offset: int = 0


def parse_ipv4_transport(packet: bytes | bytearray) -> ParsedIPv4Packet | None:
    """解析 IPv4 + TCP/UDP 包头；若不是有效 IPv4 TCP/UDP 则返回 None。"""
    if len(packet) < 20:
        return None
    ver_ihl = packet[0]
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(packet) < ihl:
        return None

    total_len = struct.unpack_from("!H", packet, 2)[0]
    proto = packet[9]
    src_ip = socket.inet_ntoa(bytes(packet[12:16]))
    dst_ip = socket.inet_ntoa(bytes(packet[16:20]))

    if proto == PROTO_TCP:
        if len(packet) < ihl + 20:
            return None
        src_port, dst_port = struct.unpack_from("!HH", packet, ihl)
        data_offset = (packet[ihl + 12] >> 4) * 4
        if data_offset < 20 or len(packet) < ihl + data_offset:
            return None
        tcp_flags = packet[ihl + 13]
        return ParsedIPv4Packet(
            ihl=ihl,
            total_len=total_len,
            protocol=PROTO_TCP,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            tcp_flags=tcp_flags,
            payload_offset=min(len(packet), ihl + data_offset),
        )

    if proto == PROTO_UDP:
        if len(packet) < ihl + 8:
            return None
        src_port, dst_port = struct.unpack_from("!HH", packet, ihl)
        return ParsedIPv4Packet(
            ihl=ihl,
            total_len=total_len,
            protocol=PROTO_UDP,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            payload_offset=ihl + 8,
        )

    return None


def _ones_complement_checksum(data: bytes) -> int:
    """计算 RFC 1071 标准的 16 位反码校验和（IPv4/TCP/UDP 通用）。"""
    if len(data) % 2 == 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def recalc_ipv4_checksums(packet: bytearray) -> None:
    """纯 Python 原地重算 IPv4 头校验和以及 TCP/UDP 传输层伪首部校验和。"""
    parsed = parse_ipv4_transport(packet)
    if parsed is None:
        return
    ihl = parsed.ihl
    # 1. 重算 IPv4 首部校验和
    packet[10:12] = b"\x00\x00"
    ip_cksum = _ones_complement_checksum(bytes(packet[:ihl]))
    struct.pack_into("!H", packet, 10, ip_cksum)

    # 2. 重算 TCP / UDP 校验和（包含 12 字节伪首部）
    transport = bytearray(packet[ihl:])
    if parsed.protocol == PROTO_TCP and len(transport) >= 20:
        transport[16:18] = b"\x00\x00"
        pseudo = (
            bytes(packet[12:16])
            + bytes(packet[16:20])
            + struct.pack("!BBH", 0, PROTO_TCP, len(transport))
        )
        cksum = _ones_complement_checksum(pseudo + bytes(transport))
        struct.pack_into("!H", packet, ihl + 16, cksum)
    elif parsed.protocol == PROTO_UDP and len(transport) >= 8:
        transport[6:8] = b"\x00\x00"
        pseudo = (
            bytes(packet[12:16])
            + bytes(packet[16:20])
            + struct.pack("!BBH", 0, PROTO_UDP, len(transport))
        )
        cksum = _ones_complement_checksum(pseudo + bytes(transport))
        # RFC 768：UDP 校验和算得 0 时写 0xFFFF
        struct.pack_into("!H", packet, ihl + 6, 0xFFFF if cksum == 0 else cksum)


def rewrite_tcp_reflection_to_local(
    packet: bytearray,
    ihl: int,
    local_relay_port: int,
) -> tuple[str, int, str, int]:
    """`streamdump` 反射技巧（出站→本地代理）：

    将 `App(src_ip:src_port) -> Remote(dst_ip:dst_port)` 改写为
    `FakeRemote(dst_ip:src_port) -> AppLocal(src_ip:local_relay_port)`，
    配合调用方将 `addr.Outbound = 0`（作为入站包重注入），
    让本地监听 `0.0.0.0:local_relay_port` 的 TCP 服务端无需修改系统路由即可接管连接！

    返回原始四元组 `(orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port)`。
    """
    orig_src_bytes = bytes(packet[12:16])
    orig_dst_bytes = bytes(packet[16:20])
    orig_src_port, orig_dst_port = struct.unpack_from("!HH", packet, ihl)

    # 交换 IP 源/目的地址，并将目的端口改为本地中继端口
    packet[12:16] = orig_dst_bytes
    packet[16:20] = orig_src_bytes
    struct.pack_into("!H", packet, ihl + 2, local_relay_port)

    return (
        socket.inet_ntoa(orig_src_bytes),
        orig_src_port,
        socket.inet_ntoa(orig_dst_bytes),
        orig_dst_port,
    )


def rewrite_tcp_reflection_to_app(
    packet: bytearray,
    ihl: int,
    orig_dst_ip: str,
    orig_dst_port: int,
    app_local_ip: str,
    app_local_port: int,
) -> None:
    """`streamdump` 反射技巧（本地代理回包→App）：

    本地中继发出的出站包原为 `AppLocal(app_local_ip:relay_port) -> FakeRemote(orig_dst_ip:app_local_port)`，
    改写回 `Remote(orig_dst_ip:orig_dst_port) -> App(app_local_ip:app_local_port)` 并以 `Outbound = 0` 注入，
    让目标软件以为自己在与真实远程服务器直连通信。
    """
    packet[12:16] = socket.inet_aton(orig_dst_ip)
    packet[16:20] = socket.inet_aton(app_local_ip)
    struct.pack_into("!HH", packet, ihl, orig_dst_port, app_local_port)


def build_ipv4_udp_packet(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    payload: bytes,
    *,
    ttl: int = 64,
    ip_id: int = 0x4242,
) -> bytearray:
    """构造一个校验和完整的 IPv4 + UDP 数据包（用于注入 DNS 响应或 UDP 代理回包）。"""
    if len(payload) > 65507:
        raise ValueError(f"UDP 载荷超出 IPv4 最大长度：{len(payload)}")
    if not (0 <= src_port <= 65535 and 0 <= dst_port <= 65535):
        raise ValueError("UDP 端口号超出 0..65535 合法范围")
    udp_len = 8 + len(payload)
    total_len = 20 + udp_len
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,  # Version=4, IHL=5 (20 bytes)
        0,
        total_len,
        ip_id & 0xFFFF,
        0x4000,  # Don't Fragment
        ttl,
        PROTO_UDP,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    udp_header = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    pkt = bytearray(ip_header + udp_header + payload)
    recalc_ipv4_checksums(pkt)
    return pkt


def extract_tls_sni(data: bytes) -> str | None:
    """从 TLS ClientHello 首包中无损提取 SNI（Server Name Indication）域名。

    即使应用没有走我们的 DNS 代理（比如内置硬编码 IP 或提前缓存了 DNS），
    只要是 HTTPS / TLS 流量，握手第一包里就会明文带着 SNI 域名。
    """
    if len(data) < 43:
        return None
    # ContentType = 0x16 (Handshake), ProtocolVersion = 0x03 0x01..0x04
    if data[0] != 0x16 or data[1] != 0x03:
        return None
    record_len = struct.unpack_from("!H", data, 3)[0]
    if len(data) < 5 + record_len:
        # 即使首包被分片，只要扩展段已完整收到也可尝试解析
        end = len(data)
    else:
        end = 5 + record_len

    pos = 5
    if pos + 4 > end or data[pos] != 0x01:  # HandshakeType = 1 (ClientHello)
        return None
    pos += 4  # type(1) + length(3)
    pos += 2 + 32  # client_version(2) + random(32)
    if pos >= end:
        return None

    # Session ID
    session_id_len = data[pos]
    pos += 1 + session_id_len
    if pos + 2 > end:
        return None

    # Cipher Suites
    cipher_suites_len = struct.unpack_from("!H", data, pos)[0]
    pos += 2 + cipher_suites_len
    if pos + 1 > end:
        return None

    # Compression Methods
    comp_len = data[pos]
    pos += 1 + comp_len
    if pos + 2 > end:
        return None

    # Extensions
    ext_total_len = struct.unpack_from("!H", data, pos)[0]
    pos += 2
    ext_end = min(end, pos + ext_total_len)

    while pos + 4 <= ext_end:
        ext_type, ext_len = struct.unpack_from("!HH", data, pos)
        pos += 4
        if pos + ext_len > ext_end:
            break
        if ext_type == 0x0000 and ext_len >= 5:  # server_name extension
            list_len = struct.unpack_from("!H", data, pos)[0]
            s_pos = pos + 2
            s_end = min(pos + ext_len, s_pos + list_len)
            while s_pos + 3 <= s_end:
                name_type = data[s_pos]
                name_len = struct.unpack_from("!H", data, s_pos + 1)[0]
                s_pos += 3
                if name_type == 0x00 and s_pos + name_len <= s_end:
                    try:
                        host = data[s_pos : s_pos + name_len].decode("ascii").lower().rstrip(".")
                    except UnicodeDecodeError:
                        return None
                    if host and len(host) <= 253 and _SAFE_DOMAIN_RE.match(host):
                        return host
                    return None
                s_pos += name_len
        pos += ext_len
    return None


def _read_dns_name(wire: bytes, offset: int) -> tuple[str, int] | None:
    """读取 DNS 压缩域名（支持 RFC 1035 指针跳转，带环路防护）。"""
    labels: list[str] = []
    jumped = False
    next_offset = offset
    pos = offset
    steps = 0

    while pos < len(wire) and steps < 128:
        steps += 1
        length = wire[pos]
        if length == 0:
            if not jumped:
                next_offset = pos + 1
            domain = ".".join(labels).lower()
            if len(domain) > 253:
                return None
            return domain, next_offset
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(wire):
                return None
            ptr = ((length & 0x3F) << 8) | wire[pos + 1]
            if ptr >= len(wire):
                return None
            if not jumped:
                next_offset = pos + 2
                jumped = True
            pos = ptr
            continue
        if (length & 0xC0) != 0:
            # RFC 1035：拒绝保留标签位（0x40 / 0x80）防止畸形解析
            return None
        pos += 1
        if pos + length > len(wire):
            return None
        try:
            label = wire[pos : pos + length].decode("ascii")
        except UnicodeDecodeError:
            return None
        labels.append(label)
        pos += length
    return None


def parse_dns_query_name(wire: bytes) -> str | None:
    """从 DNS 请求报文中提取第一个查询域名。"""
    if len(wire) < 12:
        return None
    qdcount = struct.unpack_from("!H", wire, 4)[0]
    if qdcount < 1:
        return None
    parsed = _read_dns_name(wire, 12)
    return parsed[0] if parsed else None


def extract_dns_a_records(wire: bytes) -> tuple[str | None, list[tuple[str, int]]]:
    """从 DNS 响应报文中提取 `(查询域名, [(IPv4地址, TTL), ...])`，供反查 `IP -> 域名` 使用。"""
    if len(wire) < 12:
        return None, []
    qdcount, ancount = struct.unpack_from("!HH", wire, 4)
    if qdcount > 32 or ancount > 128:
        return None, []
    pos = 12
    query_domain: str | None = None

    for idx in range(qdcount):
        parsed = _read_dns_name(wire, pos)
        if parsed is None:
            return query_domain, []
        name, pos = parsed
        if idx == 0:
            query_domain = name
        if pos + 4 > len(wire):
            return query_domain, []
        pos += 4  # QTYPE + QCLASS

    records: list[tuple[str, int]] = []
    for _ in range(ancount):
        parsed = _read_dns_name(wire, pos)
        if parsed is None:
            break
        _, pos = parsed
        if pos + 10 > len(wire):
            break
        rtype, rclass, ttl, rdlength = struct.unpack_from("!HHIH", wire, pos)
        pos += 10
        if pos + rdlength > len(wire):
            break
        if rtype == 1 and rclass == 1 and rdlength == 4:  # IN A record
            ip_str = socket.inet_ntoa(wire[pos : pos + 4])
            records.append((ip_str, max(30, min(ttl, 3600))))
        pos += rdlength

    return query_domain, records
