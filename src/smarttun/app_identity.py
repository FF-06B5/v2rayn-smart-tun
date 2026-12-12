"""零成本本地软件身份与厂商图标推断引擎（纯 Windows 本地多信号融合，0 AI 费用）。

核心目标：彻底解决“只看到 `dsaservice.exe` / `nvcontainer.exe` / `gamingservices.exe` 完全不知道是啥、
图标也只是随机字母”的痛点。

6 层本地确定性信号融合（无任何外部网络请求、无 PowerShell 子进程）：
1. Windows 服务注册表（`HKLM\\SYSTEM\\CurrentControlSet\\Services`）：读取服务显示名与真实路径，
   即使进程已退出或普通权限 `psutil` 遇 `AccessDenied` 也能还原；
2. 已安装程序注册表（`Uninstall`）：索引 `InstallLocation`、`Publisher` 与 `DisplayIcon`；
3. PE 文件版本资源（Win32 `version.dll`）：读取 `ProductName` / `FileDescription` / `CompanyName`；
4. Authenticode 数字签名发布者（Win32 `crypt32.dll`）：即使版本资源为空（如 `nvcontainer.exe`），
   也能从代码签名证书提取出 `NVIDIA Corporation` 等权威厂商；
5. 安装路径 + 文件名形态学打分：规范化厂商标识（`nvidia` / `intel` / `xbox` / `microsoft` / `adobe` 等）
   并自动判别软件类别（硬件驱动服务 / 微软 Xbox 服务 / 游戏平台 / 创作开发组件 / 桌面应用）；
6. 智能图标溯源：若服务进程自身 `.exe` 无内嵌图标，按有界安全策略查找同目录/上级厂商 GUI `.exe`/`.ico`
   或已安装程序的 `DisplayIcon`，确保后台服务也能显示官方真实图标。
"""

from __future__ import annotations

import ctypes
import os
import re
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from smarttun.models import AppIdentity

CategoryType = Literal[
    "app",
    "driver_service",
    "system_store",
    "creative_dev",
    "game_platform",
    "background_service",
]

# 严禁递归扫描的系统级/通用顶级目录，保证图标探测既安全又在毫秒内完成
_GENERIC_ROOT_DIRS: frozenset[str] = frozenset(
    {
        "c:\\",
        "d:\\",
        "e:\\",
        "c:\\windows",
        "c:\\windows\\system32",
        "c:\\windows\\syswow64",
        "c:\\windows\\systemapps",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\program files\\windowsapps",
        "c:\\program files\\common files",
        "c:\\program files (x86)\\common files",
        "c:\\programdata",
        "c:\\users",
    }
)

_GENERIC_SUBDIR_NAMES: frozenset[str] = frozenset(
    {
        "x86",
        "x64",
        "amd64",
        "win32",
        "win64",
        "bin",
        "cef",
        "app",
        "current",
        "resources",
        "service",
        "services",
        "daemon",
        "helper",
        "nvcontainer",
        "display.nvcontainer",
        "installercore",
    }
)

_SKIP_HOST_EXES: frozenset[str] = frozenset(
    {
        "svchost.exe",
        "rundll32.exe",
        "dllhost.exe",
        "conhost.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "msiexec.exe",
        "wscript.exe",
        "cscript.exe",
    }
)

_CA_CERT_MARKERS: tuple[str, ...] = (
    "digicert",
    "verisign",
    "globalsign",
    "sectigo",
    "comodoca",
    "comodo",
    "thawte",
    "symantec",
    "entrust",
    "globalsign",
    "timestamp",
    "time-stamp",
    "tsa",
    "root authority",
    "root agency",
    "certification authority",
    "code signing pca",
    "windows production pca",
    "windows hardware compatibility",
    "microsoft root",
    "class 3",
    "intermediate ca",
    "issuing ca",
)


@dataclass(frozen=True)
class _VendorProfile:
    key: str
    display_vendor: str
    default_category: CategoryType
    text_patterns: tuple[str, ...]
    exe_prefixes: tuple[str, ...] = ()
    exe_exact: tuple[str, ...] = ()


# 规范化厂商画像（用于聚合“NVIDIA Corporation”/“nvcontainer”等碎片信号，以及精准分类与兜底徽标）
_VENDOR_PROFILES: tuple[_VendorProfile, ...] = (
    _VendorProfile(
        key="nvidia",
        display_vendor="NVIDIA",
        default_category="driver_service",
        text_patterns=("nvidia", "geforce", "shadowplay", "nvcontainer", "nv_dispi"),
        exe_prefixes=("nvcontainer", "nvdisplay", "nvsphelper", "nvtelemetry", "nvoawrapper", "nvbackend", "nvsmartmax", "nvfvsdk", "nvrla", "nvapp", "nvcpl", "nvwmi", "nvxdsync"),
    ),
    _VendorProfile(
        key="intel",
        display_vendor="Intel",
        default_category="driver_service",
        text_patterns=("intel corporation", "intel(r)", "intel®", "intel driver", "driver and support assistant", "igfx", "intel graphics", "intel management"),
        exe_prefixes=("dsaservice", "dsatray", "dsaupdate", "dsaa", "igfx", "igcc", "intel", "jhi_service", "esrv_svc", "oneapp.igcc", "rstmwservice", "iaStor"),
    ),
    _VendorProfile(
        key="amd",
        display_vendor="AMD",
        default_category="driver_service",
        text_patterns=("advanced micro devices", "amd radeon", "radeon software", "amd software", "ati technologies"),
        exe_prefixes=("amdrs", "amdow", "amdcn", "amd", "radeon", "atiesrxx", "atieclxx", "cncmd"),
    ),
    _VendorProfile(
        key="xbox",
        display_vendor="Microsoft Xbox",
        default_category="system_store",
        text_patterns=("gaming services", "microsoft.gamingservices", "gaming install services", "microsoft.gamingapp", "xbox"),
        exe_prefixes=("gamingservices", "xbox"),
    ),
    _VendorProfile(
        key="microsoft",
        display_vendor="Microsoft",
        default_category="system_store",
        text_patterns=("microsoft corporation", "microsoft windows", "windowsapps\\microsoft.", "onedrive", "edgeupdate", "microsoft edge"),
        exe_prefixes=("msedge", "onedrive", "winget", "phoneexperience", "searchhost", "winstore", "msstore", "widgets", "teams", "copilot"),
    ),
    _VendorProfile(
        key="adobe",
        display_vendor="Adobe",
        default_category="creative_dev",
        text_patterns=("adobe inc", "adobe systems", "creative cloud", "acrobat", "photoshop", "premiere", "after effects"),
        exe_prefixes=("ccxprocess", "cclibrary", "creativecloud", "adobe", "armsvc", "agmservice", "agsservice", "coresync", "acrotray"),
    ),
    _VendorProfile(
        key="steam",
        display_vendor="Valve Steam",
        default_category="game_platform",
        text_patterns=("valve corp", "valve software", "steam client", "\\steam\\"),
        exe_prefixes=("steam",),
    ),
    _VendorProfile(
        key="epic",
        display_vendor="Epic Games",
        default_category="game_platform",
        text_patterns=("epic games", "unreal engine", "eosoverlay"),
        exe_prefixes=("epicgames", "epicwebhelper", "eosoverlay"),
    ),
    _VendorProfile(
        key="riot",
        display_vendor="Riot Games",
        default_category="game_platform",
        text_patterns=("riot games", "riot client", "vanguard"),
        exe_prefixes=("riot", "league", "valorant", "vgc", "vgtray"),
    ),
    _VendorProfile(
        key="ea",
        display_vendor="Electronic Arts",
        default_category="game_platform",
        text_patterns=("electronic arts", "ea desktop", "eabackgroundservice"),
        exe_prefixes=("eadesktop", "eabackground", "ealauncher", "origin"),
    ),
    _VendorProfile(
        key="ubisoft",
        display_vendor="Ubisoft",
        default_category="game_platform",
        text_patterns=("ubisoft", "uplay"),
        exe_prefixes=("upc", "ubisoft", "uplay"),
    ),
    _VendorProfile(
        key="blizzard",
        display_vendor="Blizzard",
        default_category="game_platform",
        text_patterns=("blizzard entertainment", "battle.net"),
        exe_prefixes=("battle.net", "agent.exe"),
    ),
    _VendorProfile(
        key="razer",
        display_vendor="Razer",
        default_category="driver_service",
        text_patterns=("razer inc", "razer usa", "razer synapse", "razer central"),
        exe_prefixes=("razer", "rzsynapse", "rzchroma", "gameengineservice"),
    ),
    _VendorProfile(
        key="logitech",
        display_vendor="Logitech",
        default_category="driver_service",
        text_patterns=("logitech", "lghub", "logi options"),
        exe_prefixes=("lghub", "logi", "logitech"),
    ),
    _VendorProfile(
        key="asus",
        display_vendor="ASUS",
        default_category="driver_service",
        text_patterns=("asustek", "asus ", "armoury crate", "rog live"),
        exe_prefixes=("asus", "armourycrate", "roglive", "acpowernotification", "lightingservice"),
    ),
    _VendorProfile(
        key="corsair",
        display_vendor="Corsair",
        default_category="driver_service",
        text_patterns=("corsair memory", "corsair gaming", "icue"),
        exe_prefixes=("icue", "corsair"),
    ),
    _VendorProfile(
        key="realtek",
        display_vendor="Realtek",
        default_category="driver_service",
        text_patterns=("realtek semiconductor", "realtek audio"),
        exe_prefixes=("rtkaud", "ravbg", "realtek", "rtkngui"),
    ),
    _VendorProfile(
        key="lenovo",
        display_vendor="Lenovo",
        default_category="driver_service",
        text_patterns=("lenovo", "thinkpad", "legion"),
        exe_prefixes=("lenovo", "imcontroller", "legionzone"),
    ),
    _VendorProfile(
        key="google",
        display_vendor="Google",
        default_category="app",
        text_patterns=("google llc", "google inc", "google chrome", "google update"),
        exe_prefixes=("chrome", "googleupdate", "googlecrash"),
    ),
    _VendorProfile(
        key="discord",
        display_vendor="Discord",
        default_category="app",
        text_patterns=("discord inc", "\\discord\\"),
        exe_prefixes=("discord",),
    ),
    _VendorProfile(
        key="spotify",
        display_vendor="Spotify",
        default_category="app",
        text_patterns=("spotify ab", "spotify ltd", "\\spotify\\"),
        exe_prefixes=("spotify",),
    ),
    _VendorProfile(
        key="telegram",
        display_vendor="Telegram",
        default_category="app",
        text_patterns=("telegram fz", "telegram desktop"),
        exe_prefixes=("telegram",),
    ),
    _VendorProfile(
        key="apple",
        display_vendor="Apple",
        default_category="background_service",
        text_patterns=("apple inc", "bonjour", "icloud", "itunes"),
        exe_prefixes=("icloud", "itunes", "apple", "mdnsresponder", "apsdaemon"),
    ),
    _VendorProfile(
        key="jetbrains",
        display_vendor="JetBrains",
        default_category="creative_dev",
        text_patterns=("jetbrains",),
        exe_prefixes=("idea", "pycharm", "webstorm", "clion", "goland", "datagrip", "rider", "jetbrains"),
    ),
    _VendorProfile(
        key="docker",
        display_vendor="Docker",
        default_category="creative_dev",
        text_patterns=("docker inc", "docker desktop"),
        exe_prefixes=("docker", "com.docker"),
    ),
    _VendorProfile(
        key="git",
        display_vendor="Git",
        default_category="creative_dev",
        text_patterns=("git for windows", "\\git\\mingw", "\\git\\cmd"),
        exe_prefixes=("git-remote-", "git-credential-"),
        exe_exact=("git.exe",),
    ),
    _VendorProfile(
        key="vmware",
        display_vendor="VMware",
        default_category="creative_dev",
        text_patterns=("vmware, inc", "vmware workstation"),
        exe_prefixes=("vmware", "vmnat", "vmnet"),
    ),
    _VendorProfile(
        key="tencent",
        display_vendor="Tencent",
        default_category="app",
        text_patterns=("tencent technology", "tencent", "weixin", "wechat"),
        exe_prefixes=("wechat", "weixin", "qq", "tim", "wegame", "tgp"),
    ),
    _VendorProfile(
        key="bytedance",
        display_vendor="ByteDance",
        default_category="app",
        text_patterns=("bytedance", "feishu", "douyin", "jianying", "capcut"),
        exe_prefixes=("feishu", "lark", "douyin", "jianying", "capcut"),
    ),
)

_HARDWARE_VENDOR_KEYS: frozenset[str] = frozenset(
    {"nvidia", "intel", "amd", "razer", "logitech", "asus", "corsair", "realtek", "lenovo"}
)

_SERVICE_STEM_SUFFIXES: tuple[str, ...] = (
    "service",
    "svc",
    "daemon",
    "container",
    "helper",
    "updater",
    "update",
    "broker",
    "agent",
    "monitor",
    "telemetry",
    "crashhandler",
    "watchdog",
)

_CATEGORY_META: dict[CategoryType, tuple[str, str]] = {
    "driver_service": ("硬件驱动服务", "Hardware / Driver Service"),
    "system_store": ("微软 / 系统服务", "Microsoft / System Service"),
    "creative_dev": ("创作 / 开发组件", "Creative / Dev Tool"),
    "game_platform": ("游戏平台 / 服务", "Game Platform / Service"),
    "background_service": ("后台守护服务", "Background Service"),
    "app": ("桌面应用", "Desktop App"),
}


@dataclass(frozen=True)
class _ServiceEntry:
    service_name: str
    display_name: str
    exe_path: str | None


@dataclass(frozen=True)
class _UninstallEntry:
    display_name: str
    publisher: str
    vendor_key: str
    install_dir: str | None
    icon_path: str | None
    icon_index: int


def _is_safe_local_path(raw: str | None) -> bool:
    if not raw:
        return False
    s = raw.strip()
    if s.startswith("\\\\") or s.startswith("//") or any(ch in s for ch in ("\x00", "\r", "\n")):
        return False
    return len(s) >= 4 and s[0].isalpha() and s[1] == ":" and s[2] in ("\\", "/")


def _normalize_image_path(raw: str | None) -> str | None:
    """将 Windows 注册表 ImagePath（含引号、环境变量、参数、\\SystemRoot\\）解析为干净的本地 .exe 路径。"""
    if not raw:
        return None
    s = raw.strip()
    if not s:
        return None
    if s.startswith("\\??\\"):
        s = s[4:]
    if s.lower().startswith("\\systemroot\\"):
        win_dir = os.environ.get("SystemRoot", r"C:\Windows")
        s = win_dir + s[len("\\systemroot") :]

    # 提取可执行路径（带引号或按 .exe 截断，防止路径含空格如 Program Files 被误切）
    candidate: str | None = None
    if s.startswith('"'):
        end = s.find('"', 1)
        if end > 1:
            candidate = s[1:end]
    if candidate is None:
        match = re.search(r"^(.*?\.exe)(?:\s|$)", s, flags=re.IGNORECASE)
        if match:
            candidate = match.group(1).strip('"')
        else:
            candidate = s.split(" ", 1)[0].strip('"')

    expanded = os.path.expandvars(candidate).strip()
    if not _is_safe_local_path(expanded):
        return None
    if not expanded.lower().endswith(".exe"):
        return None
    return expanded


def _parse_display_icon(raw: str | None) -> tuple[str | None, int]:
    """解析 Uninstall 注册表的 DisplayIcon（例如 `"C:\\...\\app.exe",0` 或 `C:\\...\\icon.ico`）。"""
    if not raw:
        return None, 0
    s = raw.strip()
    if not s:
        return None, 0

    idx = 0
    path_part = s
    if s.startswith('"'):
        end = s.find('"', 1)
        if end > 1:
            path_part = s[1:end]
            rest = s[end + 1 :].strip()
            if rest.startswith(","):
                try:
                    idx = int(rest[1:].strip())
                except ValueError:
                    idx = 0
    elif "," in s:
        left, right = s.rsplit(",", 1)
        try:
            idx = int(right.strip())
            path_part = left.strip()
        except ValueError:
            path_part = s

    expanded = os.path.expandvars(path_part).strip().strip('"')
    if not _is_safe_local_path(expanded):
        return None, 0
    suffix = Path(expanded).suffix.lower()
    if suffix not in (".exe", ".ico", ".dll", ".png"):
        return None, 0
    if not Path(expanded).exists():
        return None, 0
    return expanded, idx


def _clean_display_text(val: str | None) -> str:
    if not val:
        return ""
    s = re.sub(r"\s+", " ", val).strip()
    # 过滤未解析的 MUI 资源引用字符串（如 @%SystemRoot%\...,-101）
    if s.startswith("@") and (".dll" in s.lower() or ".exe" in s.lower() or ",-" in s):
        return ""
    return s


def read_pe_version_info(exe_path: str) -> dict[str, str]:
    """纯 Win32 `version.dll` 读取 PE 文件的 ProductName / FileDescription / CompanyName。"""
    if sys.platform != "win32" or not _is_safe_local_path(exe_path) or not Path(exe_path).exists():
        return {}
    try:
        version_dll = ctypes.windll.version
        version_dll.GetFileVersionInfoSizeW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
        version_dll.GetFileVersionInfoSizeW.restype = ctypes.c_uint32
        version_dll.GetFileVersionInfoW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        version_dll.GetFileVersionInfoW.restype = ctypes.c_int
        version_dll.VerQueryValueW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        version_dll.VerQueryValueW.restype = ctypes.c_int

        handle = ctypes.c_uint32(0)
        size = int(version_dll.GetFileVersionInfoSizeW(exe_path, ctypes.byref(handle)))
        if size <= 0 or size > 4 * 1024 * 1024:
            return {}

        buf = ctypes.create_string_buffer(size)
        if not version_dll.GetFileVersionInfoW(exe_path, 0, size, buf):
            return {}

        # 读取所有语言/代码页组合
        translations: list[tuple[str, str]] = []
        trans_ptr = ctypes.c_void_p(0)
        trans_len = ctypes.c_uint32(0)
        if (
            version_dll.VerQueryValueW(
                buf, r"\VarFileInfo\Translation", ctypes.byref(trans_ptr), ctypes.byref(trans_len)
            )
            and trans_ptr.value
            and trans_len.value >= 4
        ):
            count = min(trans_len.value // 4, 8)
            raw_pairs = (ctypes.c_uint16 * (count * 2)).from_address(trans_ptr.value)
            for i in range(count):
                lang = f"{raw_pairs[i * 2]:04x}"
                cp = f"{raw_pairs[i * 2 + 1]:04x}"
                translations.append((lang, cp))

        for fallback in (("0409", "04b0"), ("0409", "04e4"), ("0804", "04b0"), ("0000", "04b0")):
            if fallback not in translations:
                translations.append(fallback)

        result: dict[str, str] = {}
        for field_name in ("ProductName", "FileDescription", "CompanyName", "OriginalFilename"):
            for lang, cp in translations:
                sub = f"\\StringFileInfo\\{lang}{cp}\\{field_name}"
                val_ptr = ctypes.c_void_p(0)
                val_len = ctypes.c_uint32(0)
                if (
                    version_dll.VerQueryValueW(buf, sub, ctypes.byref(val_ptr), ctypes.byref(val_len))
                    and val_ptr.value
                    and val_len.value > 0
                ):
                    text = _clean_display_text(ctypes.wstring_at(val_ptr.value))
                    if text:
                        result[field_name] = text
                        break
        return result
    except Exception:
        return {}


def read_authenticode_signer(exe_path: str) -> str | None:
    """纯 Win32 `crypt32.dll` 读取 PE 代码签名证书中的发布者名称（如 NVIDIA Corporation）。"""
    if sys.platform != "win32" or not _is_safe_local_path(exe_path) or not Path(exe_path).exists():
        return None
    try:
        crypt32 = ctypes.windll.crypt32
        crypt32.CryptQueryObject.argtypes = [
            ctypes.c_uint32,
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        crypt32.CryptQueryObject.restype = ctypes.c_int
        crypt32.CertEnumCertificatesInStore.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        crypt32.CertEnumCertificatesInStore.restype = ctypes.c_void_p
        crypt32.CertGetNameStringW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_uint32,
        ]
        crypt32.CertGetNameStringW.restype = ctypes.c_uint32
        crypt32.CertCloseStore.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        crypt32.CertCloseStore.restype = ctypes.c_int

        h_store = ctypes.c_void_p(0)
        # CERT_QUERY_OBJECT_FILE=1, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBEDDED=1024, CERT_QUERY_FORMAT_FLAG_BINARY=2
        ok = crypt32.CryptQueryObject(
            1, exe_path, 1024, 2, 0, None, None, None, ctypes.byref(h_store), None, None
        )
        if not ok or not h_store.value:
            return None

        candidates: list[str] = []
        try:
            p_cert = ctypes.c_void_p(0)
            for _ in range(16):
                p_next = crypt32.CertEnumCertificatesInStore(h_store, p_cert)
                if not p_next:
                    break
                p_cert = ctypes.c_void_p(p_next)
                name_buf = ctypes.create_unicode_buffer(256)
                # CERT_NAME_SIMPLE_DISPLAY_TYPE = 4
                n = crypt32.CertGetNameStringW(p_cert, 4, 0, None, name_buf, 256)
                if n > 1:
                    subject = _clean_display_text(name_buf.value)
                    if subject:
                        low = subject.lower()
                        if not any(m in low for m in _CA_CERT_MARKERS):
                            candidates.append(subject)
        finally:
            crypt32.CertCloseStore(h_store, 0)

        return candidates[0] if candidates else None
    except Exception:
        return None


def file_has_embedded_icon(path: str) -> bool:
    """零句柄泄露快速探测 `.exe`/`.dll` 是否内嵌图标资源（或 `.ico`/`.png` 存在）。"""
    if not _is_safe_local_path(path):
        return False
    p = Path(path)
    if not p.exists():
        return False
    suf = p.suffix.lower()
    if suf in (".ico", ".png"):
        return p.stat().st_size > 100
    if sys.platform != "win32" or suf not in (".exe", ".dll"):
        return False
    try:
        shell32 = ctypes.windll.shell32
        shell32.ExtractIconExW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint,
        ]
        shell32.ExtractIconExW.restype = ctypes.c_uint
        count = int(shell32.ExtractIconExW(path, -1, None, None, 0))
        return count > 0
    except Exception:
        return False


def match_vendor_profile(
    *,
    exe_name: str,
    exe_path: str | None = None,
    company: str = "",
    signer: str = "",
    product: str = "",
    description: str = "",
    service_display: str = "",
    uninstall_publisher: str = "",
) -> _VendorProfile | None:
    """多信号加权打分算法：将碎片化的进程名/路径/签名/版本信息收敛到唯一规范厂商画像。"""
    exe_low = exe_name.strip().lower()
    stem = exe_low.removesuffix(".exe")

    weighted_texts: list[tuple[str, float]] = [
        (signer.lower(), 1.0),
        (company.lower(), 0.95),
        (uninstall_publisher.lower(), 0.9),
        (service_display.lower(), 0.85),
        (product.lower(), 0.8),
        (description.lower(), 0.72),
        ((exe_path or "").lower(), 0.70),
    ]

    best_profile: _VendorProfile | None = None
    best_score = 0.0

    for profile in _VENDOR_PROFILES:
        score = 0.0
        if exe_low in profile.exe_exact:
            score += 0.95
        elif any(stem.startswith(pref) for pref in profile.exe_prefixes):
            score += 0.65

        for text, weight in weighted_texts:
            if not text:
                continue
            if any(pat in text for pat in profile.text_patterns):
                score += weight

        # Xbox 属于微软子品牌：同时命中 xbox 与 microsoft 时给予 Xbox 轻微优先权，以便显示更精准的 Xbox 图标
        if profile.key == "xbox" and score >= 0.65:
            score += 0.35

        if score > best_score:
            best_score = score
            best_profile = profile

    return best_profile if best_score >= 0.60 else None


def _is_safe_scan_dir(folder: Path) -> bool:
    norm = str(folder).rstrip("\\").lower()
    if not _is_safe_local_path(str(folder)):
        return False
    if norm in _GENERIC_ROOT_DIRS or f"{norm}\\" in _GENERIC_ROOT_DIRS:
        return False
    # 拒绝扫描驱动器根目录、用户根目录、AppData 根目录
    parts = [p.lower() for p in folder.parts]
    if len(parts) <= 2:
        return False
    if len(parts) == 3 and parts[1] in ("program files", "program files (x86)", "users", "windows"):
        # 仅当是具体的厂商子目录（如 C:\Program Files\NVIDIA Corporation）才允许扫描
        if parts[1] in ("users", "windows"):
            return False
    if parts[-1] in ("appdata", "local", "roaming", "temp", "programs", "windowsapps", "system32", "syswow64"):
        return False
    return True


def _score_icon_candidate(path: Path, exe_stem: str) -> int:
    stem = path.stem.lower()
    parent_low = path.parent.name.lower()
    if any(
        bad in stem
        for bad in (
            "unins",
            "uninst",
            "crash",
            "reporter",
            "elevat",
            "redist",
            "vcredist",
            "lock",
            "unlock",
            "mods_",
            "badge",
            "check",
            "error",
            "warn",
        )
    ):
        return -50
    score = 10
    if path.suffix.lower() == ".ico":
        # 仅在文件名明显是主应用图标时给高分，避免误采 UWP assets 目录里的状态小图标
        if any(k in stem for k in ("favicon", "logo", "app", "tray", "icon", "main")) or stem == exe_stem:
            score += 30
        elif parent_low == "assets":
            return -20
        else:
            score += 6
    if any(
        good in stem
        for good in ("tray", "app", "overlay", "client", "launcher", "desktop", "ui", "gui", "control", "center", "panel")
    ):
        score += 25
    if any(svc in stem for svc in ("service", "svc", "helper", "daemon", "container", "updater", "worker")):
        score -= 12
    # 与原进程名前缀共享（如 DSATray.exe <-> DSAService.exe）加高分！
    common_prefix = 0
    for a, b in zip(stem, exe_stem, strict=False):
        if a == b:
            common_prefix += 1
        else:
            break
    if common_prefix >= 3:
        score += 20
    return score


def find_nearby_icon_source(exe_path: str, exe_name: str) -> str | None:
    """在安全有界范围内查找同目录或上级厂商目录内带官方图标的 GUI `.exe`/`.ico`。"""
    if not _is_safe_local_path(exe_path):
        return None
    p = Path(exe_path)
    if not p.parent.exists():
        return None

    exe_stem = exe_name.lower().removesuffix(".exe")
    search_dirs: list[tuple[Path, int]] = []
    if _is_safe_scan_dir(p.parent):
        search_dirs.append((p.parent, 1))
    # 若服务藏在 x86/bin/NvContainer/CEF 等二级子目录，向上退一级扫描同厂商套件（深度 <= 2）
    if p.parent.name.lower() in _GENERIC_SUBDIR_NAMES or p.parent.parent.name.lower() not in (
        "program files",
        "program files (x86)",
        "windows",
        "programs",
    ):
        parent_up = p.parent.parent
        if parent_up != p.parent and _is_safe_scan_dir(parent_up):
            search_dirs.append((parent_up, 2))

    candidates: list[tuple[int, Path]] = []
    visited_files = 0
    max_files = 45

    for root_dir, max_depth in search_dirs:
        stack: list[tuple[Path, int]] = [(root_dir, 0)]
        while stack and visited_files < max_files:
            cur, depth = stack.pop()
            try:
                entries = list(cur.iterdir())
            except OSError:
                continue
            for entry in entries:
                if visited_files >= max_files:
                    break
                try:
                    if entry.is_dir():
                        if depth < max_depth and not entry.is_symlink():
                            stack.append((entry, depth + 1))
                        continue
                    suf = entry.suffix.lower()
                    if suf not in (".exe", ".ico"):
                        continue
                    if entry.resolve() == p.resolve():
                        continue
                    visited_files += 1
                    candidates.append((_score_icon_candidate(entry, exe_stem), entry))
                except OSError:
                    continue

    candidates.sort(key=lambda pair: pair[0], reverse=True)
    for score, cand in candidates:
        if score < 0:
            continue
        cand_str = str(cand)
        if file_has_embedded_icon(cand_str):
            return cand_str
    return None


def _humanize_exe_stem(exe_name: str) -> str:
    stem = exe_name.strip().removesuffix(".exe").removesuffix(".EXE")
    if not stem:
        return exe_name
    # 将 CamelCase 或下划线/短横线拆分为可读标题
    spaced = re.sub(r"[_-]+", " ", stem)
    spaced = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", spaced).strip()
    if spaced and spaced.islower():
        spaced = spaced.capitalize()
    return spaced or exe_name


def _looks_like_raw_filename(text: str, exe_name: str) -> bool:
    low = text.strip().lower().removesuffix(".exe")
    stem = exe_name.strip().lower().removesuffix(".exe")
    return not low or low == stem


def _infer_vendor_from_path(exe_path: str | None) -> str:
    if not exe_path or not _is_safe_local_path(exe_path):
        return ""
    parts = list(Path(exe_path).parts)
    for i, part in enumerate(parts):
        pl = part.lower()
        if pl in ("program files", "program files (x86)") and i + 1 < len(parts) - 1:
            candidate = parts[i + 1]
            if candidate.lower() not in ("common files", "windowsapps", "modifiables"):
                return candidate
        if pl == "windowsapps" and i + 1 < len(parts) - 1:
            pkg = parts[i + 1].split("_", 1)[0]
            if "." in pkg:
                return pkg.split(".", 1)[0]
    return ""


def _build_category_and_summary(
    *,
    exe_name: str,
    exe_path: str | None,
    vendor: str,
    vendor_key: str,
    profile: _VendorProfile | None,
    is_service: bool,
) -> tuple[CategoryType, str, str]:
    stem = exe_name.lower().removesuffix(".exe")
    p_low = (exe_path or "").lower()
    looks_service = is_service or any(stem.endswith(suf) for suf in _SERVICE_STEM_SUFFIXES)

    if vendor_key in _HARDWARE_VENDOR_KEYS or r"\driverstore\\" in p_low:
        cat: CategoryType = "driver_service"
    elif vendor_key in ("xbox", "microsoft") or r"\windowsapps\\" in p_low:
        cat = "system_store"
    elif profile is not None:
        cat = profile.default_category
    elif looks_service:
        cat = "background_service"
    else:
        cat = "app"

    v_prefix_zh = f"{vendor} " if vendor else ""
    v_prefix_en = f"{vendor} " if vendor else ""

    if cat == "driver_service":
        return (
            cat,
            f"{v_prefix_zh}硬件驱动 / 后台组件，通常无需代理，可直接点「直连忽略」",
            f"{v_prefix_en}hardware driver / background service — usually safe to ignore",
        )
    if cat == "system_store":
        return (
            cat,
            f"{v_prefix_zh}系统或商店 / Xbox 服务，下载更新或联机异常时按需接管，否则可忽略",
            f"{v_prefix_en}system / Store / Xbox service — proxy only if downloads or login fail",
        )
    if cat == "game_platform":
        return (
            cat,
            f"{v_prefix_zh}游戏平台 / 启动器组件，商店加载慢或地区受限时建议智能接管",
            f"{v_prefix_en}game launcher / platform — use Smart Proxy if store or login is blocked",
        )
    if cat == "creative_dev":
        return (
            cat,
            f"{v_prefix_zh}创作或开发工具组件，海外账号登录/拉取资源受阻时建议智能接管",
            f"{v_prefix_en}creative / developer tool — use Smart Proxy when auth or downloads fail",
        )
    if cat == "background_service":
        return (
            cat,
            f"{v_prefix_zh}后台守护/更新服务，若非你正在使用的海外软件可点「直连忽略」",
            f"{v_prefix_en}background updater/service — safe to ignore unless needed by your app",
        )
    return (
        cat,
        f"{v_prefix_zh}桌面应用程序" if vendor else "用户桌面应用程序",
        f"{v_prefix_en}desktop application" if vendor else "Desktop application",
    )


class AppIdentityResolver:
    """线程安全、带内存缓存的本地软件身份与图标溯源器。"""

    def __init__(self, *, enable_windows_registry: bool = True) -> None:
        self._enable_registry = enable_windows_registry and sys.platform == "win32"
        self._lock = threading.Lock()
        self._reg_loaded_at: float = 0.0
        self._services_by_exe: dict[str, _ServiceEntry] = {}
        self._uninstall_by_dir: list[tuple[str, _UninstallEntry]] = []
        self._uninstall_icon_by_vendor: dict[str, tuple[str, int]] = {}
        self._identity_cache: dict[str, AppIdentity] = {}

    def _ensure_registry_indexes(self) -> None:
        if not self._enable_registry:
            return
        now = time.monotonic()
        with self._lock:
            if self._reg_loaded_at > 0 and (now - self._reg_loaded_at) < 300.0:
                return

        services = self._load_windows_services_index()
        by_dir, by_vendor = self._load_uninstall_index()

        with self._lock:
            self._services_by_exe = services
            self._uninstall_by_dir = by_dir
            self._uninstall_icon_by_vendor = by_vendor
            self._reg_loaded_at = time.monotonic()

    @staticmethod
    def _load_windows_services_index() -> dict[str, _ServiceEntry]:
        if sys.platform != "win32":
            return {}
        import winreg

        result: dict[str, _ServiceEntry] = {}
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services") as root:
                sub_count = winreg.QueryInfoKey(root)[0]
                for i in range(sub_count):
                    try:
                        svc_name = winreg.EnumKey(root, i)
                        with winreg.OpenKey(root, svc_name) as sk:
                            try:
                                raw_img, _ = winreg.QueryValueEx(sk, "ImagePath")
                            except OSError:
                                continue
                            if not isinstance(raw_img, str):
                                continue
                            exe_path = _normalize_image_path(raw_img)
                            if not exe_path:
                                continue
                            exe_key = Path(exe_path).name.lower()
                            if exe_key in _SKIP_HOST_EXES:
                                continue
                            try:
                                raw_disp, _ = winreg.QueryValueEx(sk, "DisplayName")
                                disp = _clean_display_text(raw_disp if isinstance(raw_disp, str) else "")
                            except OSError:
                                disp = ""
                            if exe_key not in result or (disp and not result[exe_key].display_name):
                                result[exe_key] = _ServiceEntry(
                                    service_name=svc_name,
                                    display_name=disp or svc_name,
                                    exe_path=exe_path if Path(exe_path).exists() else None,
                                )
                    except OSError:
                        continue
        except OSError:
            pass
        return result

    @staticmethod
    def _load_uninstall_index() -> tuple[list[tuple[str, _UninstallEntry]], dict[str, tuple[str, int]]]:
        if sys.platform != "win32":
            return [], {}
        import winreg

        by_dir: list[tuple[str, _UninstallEntry]] = []
        by_vendor: dict[str, tuple[int, str, int]] = {}
        hives = (
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        )
        for hive, subkey_path in hives:
            try:
                with winreg.OpenKey(hive, subkey_path) as root:
                    count = winreg.QueryInfoKey(root)[0]
                    for i in range(count):
                        try:
                            name = winreg.EnumKey(root, i)
                            with winreg.OpenKey(root, name) as sk:
                                def _read_str(val_name: str) -> str:
                                    try:
                                        v, _ = winreg.QueryValueEx(sk, val_name)
                                        return _clean_display_text(v if isinstance(v, str) else "")
                                    except OSError:
                                        return ""

                                disp = _read_str("DisplayName")
                                pub = _read_str("Publisher")
                                inst = _read_str("InstallLocation")
                                raw_icon = _read_str("DisplayIcon")
                                if not disp and not pub:
                                    continue

                                icon_path, icon_idx = _parse_display_icon(raw_icon)
                                prof = match_vendor_profile(
                                    exe_name=Path(icon_path).name if icon_path else disp,
                                    exe_path=inst or icon_path,
                                    company=pub,
                                    product=disp,
                                    uninstall_publisher=pub,
                                )
                                v_key = prof.key if prof else ""

                                norm_dir: str | None = None
                                if inst and _is_safe_local_path(inst):
                                    nd = inst.rstrip("\\").lower()
                                    if nd not in _GENERIC_ROOT_DIRS:
                                        norm_dir = nd

                                entry = _UninstallEntry(
                                    display_name=disp,
                                    publisher=pub,
                                    vendor_key=v_key,
                                    install_dir=norm_dir,
                                    icon_path=icon_path,
                                    icon_index=icon_idx,
                                )
                                if norm_dir:
                                    by_dir.append((norm_dir, entry))

                                if v_key and icon_path and file_has_embedded_icon(icon_path):
                                    # 给高质量非卸载器图标更高分
                                    i_low = Path(icon_path).name.lower()
                                    rank = 20
                                    if i_low.endswith(".ico"):
                                        rank += 15
                                    if any(b in i_low for b in ("unins", "uninst", "setup", "install")):
                                        rank -= 8
                                    prev = by_vendor.get(v_key)
                                    if prev is None or rank > prev[0]:
                                        by_vendor[v_key] = (rank, icon_path, icon_idx)
                        except OSError:
                            continue
            except OSError:
                continue

        # 按目录路径长度降序，优先命中更具体的子目录
        by_dir.sort(key=lambda item: len(item[0]), reverse=True)
        vendor_icons = {k: (p, idx) for k, (_rank, p, idx) in by_vendor.items()}
        return by_dir, vendor_icons

    def resolve_service_exe_path(self, exe_name: str) -> str | None:
        """即便普通权限 psutil 遇 AccessDenied，也能通过服务注册表找回真实 exe 路径。"""
        self._ensure_registry_indexes()
        entry = self._services_by_exe.get(exe_name.strip().lower())
        return entry.exe_path if entry else None

    def resolve(self, exe_name: str, exe_path: str | None = None) -> AppIdentity:
        """融合全部 6 层本地信号，返回软件的真实名称、厂商、分类与最佳官方图标源。"""
        key = exe_name.strip().lower()
        clean_path = exe_path if (exe_path and _is_safe_local_path(exe_path) and Path(exe_path).exists()) else None
        cache_key = f"{key}|{(clean_path or '').lower()}"

        with self._lock:
            cached = self._identity_cache.get(cache_key)
            if cached is not None:
                return cached

        self._ensure_registry_indexes()

        svc = self._services_by_exe.get(key)
        effective_path = clean_path or (svc.exe_path if svc else None)

        # 查找是否位于已安装程序目录内
        matched_uninstall: _UninstallEntry | None = None
        if effective_path:
            p_low = effective_path.lower()
            for inst_dir, u_entry in self._uninstall_by_dir:
                if p_low.startswith(inst_dir + "\\") or p_low == inst_dir:
                    matched_uninstall = u_entry
                    break

        pe_info = read_pe_version_info(effective_path) if effective_path else {}
        signer = read_authenticode_signer(effective_path) if effective_path else None

        company = pe_info.get("CompanyName", "")
        product = pe_info.get("ProductName", "")
        file_desc = pe_info.get("FileDescription", "")
        svc_disp = svc.display_name if svc else ""
        uninst_pub = matched_uninstall.publisher if matched_uninstall else ""
        uninst_name = matched_uninstall.display_name if matched_uninstall else ""

        profile = match_vendor_profile(
            exe_name=key,
            exe_path=effective_path,
            company=company,
            signer=signer or "",
            product=product,
            description=file_desc,
            service_display=svc_disp,
            uninstall_publisher=uninst_pub,
        )

        # 确定厂商展示名与规范 key
        vendor_key = profile.key if profile else ""
        raw_vendor = (
            (profile.display_vendor if profile else "")
            or company
            or (signer or "")
            or uninst_pub
            or _infer_vendor_from_path(effective_path)
        )
        vendor = _clean_display_text(raw_vendor)

        # 确定人类可读软件显示名（按信息质量优先级：丰富全名 > 带正确大小写的官方产品名 > 兜底美化名）
        rich_candidates = (
            product if not _looks_like_raw_filename(product, key) else "",
            svc_disp if not _looks_like_raw_filename(svc_disp, key) else "",
            file_desc if not _looks_like_raw_filename(file_desc, key) else "",
            uninst_name,
        )
        display_name = next((c for c in rich_candidates if c), "")
        if not display_name:
            # 即使 ProductName 与 exe 同名（例如 "Spotify" / "Antigravity"），保留官方原大小写
            display_name = next((c for c in (product, file_desc, svc_disp) if c), "")
        if not display_name:
            human = _humanize_exe_stem(key)
            if vendor and vendor.lower() not in human.lower() and vendor_key in _HARDWARE_VENDOR_KEYS:
                display_name = f"{vendor} {human}"
            else:
                display_name = human

        # 记录主导信号源与置信度
        sources: list[str] = []
        confidence = 0.35
        if pe_info:
            sources.append("pe_version")
            confidence = max(confidence, 0.92)
        if signer:
            sources.append("authenticode")
            confidence = max(confidence, 0.94)
        if svc:
            sources.append("win_service")
            confidence = max(confidence, 0.90)
        if matched_uninstall:
            sources.append("uninstall_reg")
            confidence = max(confidence, 0.88)
        if profile and not sources:
            sources.append("heuristic")
            confidence = max(confidence, 0.72)
        source_tag = "+".join(sources) if sources else "heuristic"

        cat, summary_zh, summary_en = _build_category_and_summary(
            exe_name=key,
            exe_path=effective_path,
            vendor=vendor,
            vendor_key=vendor_key,
            profile=profile,
            is_service=svc is not None,
        )
        cat_zh, cat_en = _CATEGORY_META[cat]

        # 多级真实图标源定位：自身 exe -> 同目录/厂商目录 GUI exe/ico -> Uninstall DisplayIcon
        icon_source: str | None = None
        icon_index = 0
        if effective_path and file_has_embedded_icon(effective_path):
            icon_source = effective_path
        elif effective_path:
            nearby = find_nearby_icon_source(effective_path, key)
            if nearby:
                icon_source = nearby

        if icon_source is None and matched_uninstall and matched_uninstall.icon_path:
            if file_has_embedded_icon(matched_uninstall.icon_path):
                icon_source = matched_uninstall.icon_path
                icon_index = matched_uninstall.icon_index

        # 仅对硬件驱动/统一套件厂商跨进程复用 Uninstall 厂商图标，避免多产品大厂（如 Google）把 Chrome 图标套给其他产品
        allow_vendor_icon_reuse = (
            vendor_key in _HARDWARE_VENDOR_KEYS
            or vendor_key in ("adobe", "vmware", "apple", "steam", "epic", "riot")
            or cat in ("driver_service", "background_service")
        )
        if icon_source is None and vendor_key and allow_vendor_icon_reuse:
            v_icon = self._uninstall_icon_by_vendor.get(vendor_key)
            if v_icon and file_has_embedded_icon(v_icon[0]):
                icon_source, icon_index = v_icon

        identity = AppIdentity(
            exe_name=key,
            display_name=display_name,
            vendor=vendor,
            vendor_key=vendor_key,
            category=cat,
            category_label_zh=cat_zh,
            category_label_en=cat_en,
            summary_zh=summary_zh,
            summary_en=summary_en,
            exe_path=effective_path,
            icon_source_path=icon_source,
            icon_index=icon_index,
            source=source_tag,
            confidence=round(confidence, 2),
        )

        with self._lock:
            if len(self._identity_cache) > 1024:
                self._identity_cache.clear()
            self._identity_cache[cache_key] = identity
        return identity


# 全局共享单例，避免重复扫描 Windows 注册表
_DEFAULT_RESOLVER = AppIdentityResolver()


def get_default_identity_resolver() -> AppIdentityResolver:
    return _DEFAULT_RESOLVER
