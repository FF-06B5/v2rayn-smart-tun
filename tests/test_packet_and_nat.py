"""M2 测试：WinDivert 2.2 ABI 尺寸校验、报文解析、NAT 反射改写、TLS SNI 与 DNS 解析。"""

from __future__ import annotations

import ctypes
import socket
import struct

from smarttun.interceptor.nat import DnsDomainCache, NatEntry, NatTable
from smarttun.interceptor.packet import (
    PROTO_TCP,
    PROTO_UDP,
    build_ipv4_udp_packet,
    extract_dns_a_records,
    extract_tls_sni,
    parse_dns_query_name,
    parse_ipv4_transport,
    recalc_ipv4_checksums,
    rewrite_tcp_reflection_to_app,
    rewrite_tcp_reflection_to_local,
)
from smarttun.interceptor.windivert_ffi import WINDIVERT_ADDRESS, WINDIVERT_DATA_SOCKET
from smarttun.models import AppPolicy


def _build_ipv4_tcp_syn(src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> bytearray:
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        40,
        0x1234,
        0x4000,
        64,
        PROTO_TCP,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    # 20-byte TCP header with SYN flag (0x02)
    tcp_hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, 1000, 0, 0x50, 0x02, 65535, 0, 0)
    pkt = bytearray(ip_hdr + tcp_hdr)
    recalc_ipv4_checksums(pkt)
    return pkt


def _build_tls_client_hello(sni: str) -> bytes:
    host = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(host)) + host
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    extensions = struct.pack("!H", len(sni_ext)) + sni_ext

    body = (
        b"\x03\x03"  # TLS 1.2
        + (b"\x11" * 32)  # random
        + b"\x00"  # session_id len = 0
        + struct.pack("!HH", 2, 0x1301)  # 1 cipher suite
        + b"\x01\x00"  # compression methods
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def _build_dns_response(domain: str, ip_str: str, ttl: int = 120) -> bytes:
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    header = struct.pack("!HHHHHH", 0xABCD, 0x8180, 1, 1, 0, 0)
    question = qname + struct.pack("!HH", 1, 1)
    # Answer uses compression pointer 0xC00C pointing to question name at offset 12
    answer = struct.pack("!HHHIH", 0xC00C, 1, 1, ttl, 4) + socket.inet_aton(ip_str)
    return header + question + answer


def test_windivert_address_abi_size_is_80_bytes() -> None:
    assert ctypes.sizeof(WINDIVERT_ADDRESS) == 80
    assert ctypes.sizeof(WINDIVERT_DATA_SOCKET) <= 64


def test_streamdump_tcp_reflection_round_trip() -> None:
    pkt = _build_ipv4_tcp_syn("192.168.1.50", 54321, "104.18.1.2", 443)
    parsed = parse_ipv4_transport(pkt)
    assert parsed is not None
    assert parsed.src_ip == "192.168.1.50"
    assert parsed.dst_ip == "104.18.1.2"
    assert parsed.src_port == 54321
    assert parsed.dst_port == 443
    assert parsed.tcp_flags == 0x02

    # 1. 出站反射至本地中继端口 17891
    orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port = rewrite_tcp_reflection_to_local(
        pkt, parsed.ihl, local_relay_port=17891
    )
    recalc_ipv4_checksums(pkt)
    assert (orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port) == (
        "192.168.1.50",
        54321,
        "104.18.1.2",
        443,
    )
    after_out = parse_ipv4_transport(pkt)
    assert after_out is not None
    assert after_out.src_ip == "104.18.1.2"
    assert after_out.src_port == 54321
    assert after_out.dst_ip == "192.168.1.50"
    assert after_out.dst_port == 17891

    # 2. 本地代理发出回包（Src=192.168.1.50:17891 -> Dst=104.18.1.2:54321）反射回 App
    reply_pkt = _build_ipv4_tcp_syn("192.168.1.50", 17891, "104.18.1.2", 54321)
    reply_parsed = parse_ipv4_transport(reply_pkt)
    assert reply_parsed is not None
    rewrite_tcp_reflection_to_app(
        reply_pkt,
        reply_parsed.ihl,
        orig_dst_ip="104.18.1.2",
        orig_dst_port=443,
        app_local_ip="192.168.1.50",
        app_local_port=54321,
    )
    recalc_ipv4_checksums(reply_pkt)
    final_reply = parse_ipv4_transport(reply_pkt)
    assert final_reply is not None
    assert final_reply.src_ip == "104.18.1.2"
    assert final_reply.src_port == 443
    assert final_reply.dst_ip == "192.168.1.50"
    assert final_reply.dst_port == 54321


def test_build_ipv4_udp_packet() -> None:
    pkt = build_ipv4_udp_packet("1.1.1.1", 53, "192.168.1.50", 60000, b"hello-dns")
    parsed = parse_ipv4_transport(pkt)
    assert parsed is not None
    assert parsed.protocol == PROTO_UDP
    assert parsed.src_ip == "1.1.1.1"
    assert parsed.src_port == 53
    assert parsed.dst_ip == "192.168.1.50"
    assert parsed.dst_port == 60000
    assert bytes(pkt[parsed.payload_offset :]) == b"hello-dns"


def test_tls_sni_extraction() -> None:
    hello = _build_tls_client_hello("api.openai.com")
    assert extract_tls_sni(hello) == "api.openai.com"
    assert extract_tls_sni(b"GET / HTTP/1.1\r\n") is None


def test_dns_parsing_and_nat_tables() -> None:
    wire = _build_dns_response("api.example.com", "93.184.216.34", ttl=180)
    assert parse_dns_query_name(wire) == "api.example.com"
    domain, records = extract_dns_a_records(wire)
    assert domain == "api.example.com"
    assert records == [("93.184.216.34", 180)]

    dns_cache = DnsDomainCache()
    dns_cache.record("93.184.216.34", domain, ttl=180)
    assert dns_cache.lookup("93.184.216.34") == "api.example.com"

    nat = NatTable()
    nat.put(
        NatEntry(
            app_local_ip="192.168.1.50",
            app_local_port=54321,
            orig_dst_ip="93.184.216.34",
            orig_dst_port=443,
            pid=9999,
            exe_name="test.exe",
            policy=AppPolicy.SMART_PROXY,
        )
    )
    found = nat.get(54321)
    assert found is not None
    assert found.orig_dst_ip == "93.184.216.34"
    assert nat.active_count() == 1

    # 端口复用安全：新连接覆盖后，旧连接的延迟清理绝不能误删新连接
    newer = NatEntry(
        app_local_ip="192.168.1.50",
        app_local_port=54321,
        orig_dst_ip="1.1.1.1",
        orig_dst_port=443,
        pid=9999,
        exe_name="test.exe",
        policy=AppPolicy.FORCE_PROXY,
    )
    nat.put(newer)
    assert nat.remove_if_same(54321, found) is False
    assert nat.get(54321) is newer
    assert nat.remove_if_same(54321, newer) is True
    assert nat.active_count() == 0


def test_adversarial_packet_and_nat_bounds() -> None:
    import pytest

    # 1. 超长 UDP 载荷与越界端口必须明确报错而非触发 struct.error / 截断
    with pytest.raises(ValueError, match="UDP"):
        build_ipv4_udp_packet("1.1.1.1", 53, "192.168.1.50", 60000, b"x" * 65508)
    with pytest.raises(ValueError, match="端口"):
        build_ipv4_udp_packet("1.1.1.1", 70000, "192.168.1.50", 60000, b"ok")

    # 2. 畸形 SNI（含控制符/空格）必须被安全拒绝
    bad_hello = _build_tls_client_hello("evil host\r\n")
    assert extract_tls_sni(bad_hello) is None

    # 3. DNS 压缩指针自环、保留标签位与超大 ancount 不得死循环或崩溃
    loop_dns = struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
    assert parse_dns_query_name(loop_dns) is None
    bad_label_dns = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x41a\x00\x00\x01\x00\x01"
    assert parse_dns_query_name(bad_label_dns) is None
    huge_counts_dns = struct.pack("!HHHHHH", 1, 0x8180, 1, 65535, 0, 0) + b"\x01a\x00\x00\x01\x00\x01"
    assert extract_dns_a_records(huge_counts_dns) == (None, [])

    # 4. NatTable 在海量连接洪泛下自动淘汰，内存保持有界
    bounded = NatTable(idle_ttl=300.0, max_entries=64)
    for p in range(10000, 10200):
        bounded.put(
            NatEntry(
                app_local_ip="192.168.1.50",
                app_local_port=p,
                orig_dst_ip="1.1.1.1",
                orig_dst_port=443,
                pid=100,
                exe_name="flood.exe",
                policy=AppPolicy.SMART_PROXY,
            )
        )
    assert bounded.active_count() <= 64
