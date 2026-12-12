"""WinDivert 2.2 C ABI 精确 `ctypes` 绑定。

结构体与枚举严格对齐官方 `include/windivert.h` (WinDivert 2.2.x, x64 Windows)：
- `sizeof(WINDIVERT_ADDRESS) == 80` 字节
- `WINDIVERT_LAYER_NETWORK = 0`, `WINDIVERT_LAYER_FLOW = 2`, `WINDIVERT_LAYER_SOCKET = 3`
- `WINDIVERT_DATA_SOCKET` 中的 `LocalAddr` / `RemoteAddr` 和 `LocalPort` / `RemotePort`
  均采用主机字节序（IPv4 存在 `Addr[0]` 低 32 位中）。
"""

from __future__ import annotations

import ctypes
import socket
import struct
from pathlib import Path

from smarttun.interceptor.driver_setup import find_windivert_dll, verify_windivert_integrity

# --- WinDivert 2.2 Layer 枚举 ---
WINDIVERT_LAYER_NETWORK = 0
WINDIVERT_LAYER_NETWORK_FORWARD = 1
WINDIVERT_LAYER_FLOW = 2
WINDIVERT_LAYER_SOCKET = 3
WINDIVERT_LAYER_REFLECT = 4

# --- WinDivert 2.2 Event 枚举 ---
WINDIVERT_EVENT_NETWORK_PACKET = 0
WINDIVERT_EVENT_FLOW_ESTABLISHED = 1
WINDIVERT_EVENT_FLOW_DELETED = 2
WINDIVERT_EVENT_SOCKET_BIND = 3
WINDIVERT_EVENT_SOCKET_CONNECT = 4
WINDIVERT_EVENT_SOCKET_LISTEN = 5
WINDIVERT_EVENT_SOCKET_ACCEPT = 6
WINDIVERT_EVENT_SOCKET_CLOSE = 7
WINDIVERT_EVENT_REFLECT_OPEN = 8
WINDIVERT_EVENT_REFLECT_CLOSE = 9

# --- Open Flags ---
WINDIVERT_FLAG_SNIFF = 0x0001
WINDIVERT_FLAG_DROP = 0x0002
WINDIVERT_FLAG_RECV_ONLY = 0x0004
WINDIVERT_FLAG_SEND_ONLY = 0x0008
WINDIVERT_FLAG_NO_INSTALL = 0x0010
WINDIVERT_FLAG_FRAGMENTS = 0x0020

# --- Shutdown Modes ---
WINDIVERT_SHUTDOWN_RECV = 0x1
WINDIVERT_SHUTDOWN_SEND = 0x2
WINDIVERT_SHUTDOWN_BOTH = 0x3

# --- Checksum Flags ---
WINDIVERT_HELPER_NO_IP_CHECKSUM = 0x0001
WINDIVERT_HELPER_NO_ICMP_CHECKSUM = 0x0002
WINDIVERT_HELPER_NO_ICMPV6_CHECKSUM = 0x0004
WINDIVERT_HELPER_NO_TCP_CHECKSUM = 0x0008
WINDIVERT_HELPER_NO_UDP_CHECKSUM = 0x0010

INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
WINDIVERT_MTU_MAX = 40 + 0xFFFF


class WINDIVERT_DATA_NETWORK(ctypes.Structure):
    _fields_ = [
        ("IfIdx", ctypes.c_uint32),
        ("SubIfIdx", ctypes.c_uint32),
    ]


class WINDIVERT_DATA_FLOW(ctypes.Structure):
    _fields_ = [
        ("EndpointId", ctypes.c_uint64),
        ("ParentEndpointId", ctypes.c_uint64),
        ("ProcessId", ctypes.c_uint32),
        ("LocalAddr", ctypes.c_uint32 * 4),
        ("RemoteAddr", ctypes.c_uint32 * 4),
        ("LocalPort", ctypes.c_uint16),
        ("RemotePort", ctypes.c_uint16),
        ("Protocol", ctypes.c_uint8),
    ]


class WINDIVERT_DATA_SOCKET(ctypes.Structure):
    _fields_ = [
        ("EndpointId", ctypes.c_uint64),
        ("ParentEndpointId", ctypes.c_uint64),
        ("ProcessId", ctypes.c_uint32),
        ("LocalAddr", ctypes.c_uint32 * 4),
        ("RemoteAddr", ctypes.c_uint32 * 4),
        ("LocalPort", ctypes.c_uint16),
        ("RemotePort", ctypes.c_uint16),
        ("Protocol", ctypes.c_uint8),
    ]


class WINDIVERT_DATA_REFLECT(ctypes.Structure):
    _fields_ = [
        ("Timestamp", ctypes.c_int64),
        ("ProcessId", ctypes.c_uint32),
        ("Layer", ctypes.c_uint32),
        ("Flags", ctypes.c_uint64),
        ("Priority", ctypes.c_int16),
    ]


class WINDIVERT_ADDRESS_UNION(ctypes.Union):
    _fields_ = [
        ("Network", WINDIVERT_DATA_NETWORK),
        ("Flow", WINDIVERT_DATA_FLOW),
        ("Socket", WINDIVERT_DATA_SOCKET),
        ("Reflect", WINDIVERT_DATA_REFLECT),
        ("Reserved3", ctypes.c_uint8 * 64),
    ]


class WINDIVERT_ADDRESS(ctypes.Structure):
    """对齐 WinDivert 2.2 官方 80 字节地址结构。"""

    _fields_ = [
        ("Timestamp", ctypes.c_int64),
        ("Layer", ctypes.c_uint32, 8),
        ("Event", ctypes.c_uint32, 8),
        ("Sniffed", ctypes.c_uint32, 1),
        ("Outbound", ctypes.c_uint32, 1),
        ("Loopback", ctypes.c_uint32, 1),
        ("Impostor", ctypes.c_uint32, 1),
        ("IPv6", ctypes.c_uint32, 1),
        ("IPChecksum", ctypes.c_uint32, 1),
        ("TCPChecksum", ctypes.c_uint32, 1),
        ("UDPChecksum", ctypes.c_uint32, 1),
        ("Reserved1", ctypes.c_uint32, 8),
        ("Reserved2", ctypes.c_uint32),
        ("Union", WINDIVERT_ADDRESS_UNION),
    ]


def ipv4_words_to_str(addr_words: ctypes.Array[ctypes.c_uint32]) -> str:
    """将 `WINDIVERT_DATA_SOCKET` 中的主机字节序 IPv4 字转为点分十进制字符串。"""
    word0 = int(addr_words[0])
    if word0 == 0:
        return "0.0.0.0"
    return socket.inet_ntoa(struct.pack("!I", word0))


class WinDivertDLL:
    """封装 WinDivert.dll 核心 API 的轻量 Python 包装类。"""

    def __init__(self, dll_path: str | Path | None = None) -> None:
        resolved = Path(dll_path) if dll_path else find_windivert_dll()
        if resolved is None or not resolved.exists():
            raise FileNotFoundError(
                "未找到 WinDivert.dll / WinDivert64.sys，请先运行 `smarttun setup-driver` 下载驱动。"
            )
        # 管理员加载 DLL/SYS 前强制二次校验官方 SHA-256，杜绝本地 DLL 劫持
        verify_windivert_integrity(resolved)
        self.dll_path = resolved
        self._dll = ctypes.WinDLL(str(resolved), use_last_error=True)
        self._bind_prototypes()

    def _bind_prototypes(self) -> None:
        d = self._dll
        d.WinDivertOpen.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int16, ctypes.c_uint64]
        d.WinDivertOpen.restype = ctypes.c_void_p

        d.WinDivertRecv.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.POINTER(ctypes.c_uint),
            ctypes.POINTER(WINDIVERT_ADDRESS),
        ]
        d.WinDivertRecv.restype = ctypes.c_bool

        d.WinDivertSend.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.POINTER(ctypes.c_uint),
            ctypes.POINTER(WINDIVERT_ADDRESS),
        ]
        d.WinDivertSend.restype = ctypes.c_bool

        d.WinDivertShutdown.argtypes = [ctypes.c_void_p, ctypes.c_int]
        d.WinDivertShutdown.restype = ctypes.c_bool

        d.WinDivertClose.argtypes = [ctypes.c_void_p]
        d.WinDivertClose.restype = ctypes.c_bool

        d.WinDivertHelperCalcChecksums.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.POINTER(WINDIVERT_ADDRESS),
            ctypes.c_uint64,
        ]
        d.WinDivertHelperCalcChecksums.restype = ctypes.c_bool

    def open(
        self,
        filter_expr: str,
        *,
        layer: int = WINDIVERT_LAYER_NETWORK,
        priority: int = 0,
        flags: int = 0,
    ) -> int:
        handle = self._dll.WinDivertOpen(filter_expr.encode("ascii"), layer, priority, flags)
        if not handle or handle == INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            raise OSError(err, f"WinDivertOpen({filter_expr!r}, layer={layer}) 失败，Win32 错误码={err}")
        return int(handle)

    def recv_packet(
        self, handle: int, buf: ctypes.Array[ctypes.c_char]
    ) -> tuple[bytearray, WINDIVERT_ADDRESS] | None:
        recv_len = ctypes.c_uint(0)
        addr = WINDIVERT_ADDRESS()
        ok = self._dll.WinDivertRecv(
            ctypes.c_void_p(handle),
            buf,
            len(buf),
            ctypes.byref(recv_len),
            ctypes.byref(addr),
        )
        if not ok:
            return None
        return bytearray(buf.raw[: recv_len.value]), addr

    def recv_socket_event(self, handle: int) -> tuple[int, WINDIVERT_DATA_SOCKET] | None:
        addr = WINDIVERT_ADDRESS()
        ok = self._dll.WinDivertRecv(
            ctypes.c_void_p(handle),
            None,
            0,
            None,
            ctypes.byref(addr),
        )
        if not ok:
            return None
        return int(addr.Event), addr.Union.Socket

    def calc_checksums(self, packet: bytearray, addr: WINDIVERT_ADDRESS, flags: int = 0) -> bool:
        buf = (ctypes.c_char * len(packet)).from_buffer(packet)
        return bool(
            self._dll.WinDivertHelperCalcChecksums(buf, len(packet), ctypes.byref(addr), flags)
        )

    def send_packet(self, handle: int, packet: bytearray | bytes, addr: WINDIVERT_ADDRESS) -> bool:
        raw = bytes(packet) if not isinstance(packet, bytearray) else packet
        if isinstance(raw, bytearray):
            buf = (ctypes.c_char * len(raw)).from_buffer(raw)
        else:
            buf = ctypes.create_string_buffer(raw, len(raw))
        send_len = ctypes.c_uint(0)
        return bool(
            self._dll.WinDivertSend(
                ctypes.c_void_p(handle),
                buf,
                len(raw),
                ctypes.byref(send_len),
                ctypes.byref(addr),
            )
        )

    def shutdown(self, handle: int, how: int = WINDIVERT_SHUTDOWN_BOTH) -> bool:
        return bool(self._dll.WinDivertShutdown(ctypes.c_void_p(handle), how))

    def close(self, handle: int) -> bool:
        return bool(self._dll.WinDivertClose(ctypes.c_void_p(handle)))
