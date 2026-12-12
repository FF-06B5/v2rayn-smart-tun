"""WinDivert 2.2.2 官方签名驱动检测、下载校验与 Windows UAC 提权辅助。

为什么要通过命令下载而不是把 `.sys`/`.dll` 提交到 Git？
1. 开源社区规范：不在源码仓库塞入二进制内核驱动，用户透明可审计；
2. 驱动来自官方签名发布包（LGPLv3），支持 Windows 10/11 Secure Boot。
"""

from __future__ import annotations

import ctypes
import hashlib
import io
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import httpx

from smarttun.config import default_runtime_dir

WINDIVERT_VERSION = "2.2.2"
WINDIVERT_URLS: tuple[str, ...] = (
    "https://github.com/basil00/Divert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip",
    "https://reqrypt.org/download/WinDivert-2.2.2-A.zip",
)
# 官方 WinDivert 2.2.2-A x64 签名文件的已知 SHA-256 校验值（防篡改与中间人攻击）
EXPECTED_WINDIVERT_SHA256: dict[str, str] = {
    "WinDivert.dll": "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2",
    "WinDivert64.sys": "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
}


def is_admin() -> bool:
    """判断当前进程是否拥有 Windows 管理员权限（加载 WinDivert64.sys 必需）。"""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(args: list[str] | None = None) -> bool:
    """触发 Windows UAC 提权弹窗，以管理员身份重新启动当前命令。"""
    if sys.platform != "win32":
        return False
    cli_args = args if args is not None else sys.argv[1:]
    # 兼容开发态 uv venv（优先 pythonw.exe 避免弹黑框）和 PyInstaller 独立 EXE
    if getattr(sys, "frozen", False):
        executable = sys.executable
        params = subprocess.list2cmdline(cli_args)
        cwd = str(Path(sys.executable).parent)
    else:
        exe = Path(sys.executable)
        pyw = exe.with_name("pythonw.exe") if exe.name.lower() == "python.exe" else exe
        executable = str(pyw if pyw.exists() else exe)
        params = subprocess.list2cmdline(["-m", "smarttun", *cli_args])
        cwd = os.getcwd()
    ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", executable, params, cwd, 1)
    return int(ret) > 32


def windivert_dir(runtime_dir: Path | None = None) -> Path:
    return (runtime_dir or default_runtime_dir()) / "windivert"


def verify_windivert_integrity(dll_path: Path) -> None:
    """在以管理员加载 WinDivert.dll / WinDivert64.sys 前强制核验官方 SHA-256，防止本地 DLL 劫持提权。"""
    sys_path = dll_path.parent / "WinDivert64.sys"
    for target in (dll_path, sys_path):
        if not target.exists():
            raise FileNotFoundError(f"缺少 WinDivert 驱动文件：{target}")
        expected = EXPECTED_WINDIVERT_SHA256.get(target.name)
        if expected:
            actual = hashlib.sha256(target.read_bytes()).hexdigest().lower()
            if actual != expected:
                raise RuntimeError(
                    f"安全拦截：{target.name} SHA-256 校验失败（可能已被篡改），拒绝以管理员权限加载！"
                    "请运行 `smarttun setup-driver --force` 重新获取官方签名文件。"
                )


def find_windivert_dll(runtime_dir: Path | None = None) -> Path | None:
    """查找已就绪的 `WinDivert.dll`（并确认同目录下存在 `WinDivert64.sys`）。"""
    candidates = [
        windivert_dir(runtime_dir),
        Path.cwd() / ".runtime" / "windivert",
    ]
    if getattr(sys, "frozen", False):
        candidates.insert(0, Path(sys.executable).parent / "windivert")
        candidates.insert(0, Path(sys.executable).parent)
    else:
        repo_root = Path(__file__).resolve().parents[3]
        candidates.append(repo_root / ".runtime" / "windivert")

    for folder in candidates:
        dll = folder / "WinDivert.dll"
        sys_file = folder / "WinDivert64.sys"
        if dll.exists() and sys_file.exists():
            return dll
    return None


def download_and_install_windivert(
    runtime_dir: Path | None = None,
    *,
    force: bool = False,
    timeout: float = 45.0,
    proxy_url: str | None = None,
) -> tuple[Path, str]:
    """从官方发布源下载 WinDivert 2.2.2 x64 驱动并释放到运行目录。

    支持优先直连/系统代理下载；若网络受限且提供了本地代理（如 v2rayN `http://127.0.0.1:10808`），
    会自动回退经本地代理拉取，并在写入磁盘前强制执行官方 SHA-256 校验。
    返回 `(WinDivert.dll 路径, 压缩包 SHA-256 摘要)`。
    """
    target_dir = windivert_dir(runtime_dir)
    dll_path = target_dir / "WinDivert.dll"
    sys_path = target_dir / "WinDivert64.sys"

    if not force and dll_path.exists() and sys_path.exists():
        try:
            verify_windivert_integrity(dll_path)
            digest = hashlib.sha256(dll_path.read_bytes()).hexdigest()
            return dll_path, digest
        except (FileNotFoundError, RuntimeError):
            # 若磁盘现有驱动文件校验失败或已损坏，自动重新下载官方签名版本覆盖
            pass

    last_err: Exception | None = None
    content: bytes | None = None
    proxy_attempts: list[str | None] = [None]
    if proxy_url:
        proxy_attempts.append(proxy_url)

    for chosen_proxy in proxy_attempts:
        client_kwargs: dict[str, object] = {"follow_redirects": True, "timeout": timeout}
        if chosen_proxy is not None:
            client_kwargs["proxy"] = chosen_proxy
            client_kwargs["trust_env"] = False
        try:
            with httpx.Client(**client_kwargs) as client:  # type: ignore[arg-type]
                for url in WINDIVERT_URLS:
                    try:
                        resp = client.get(url)
                        resp.raise_for_status()
                        content = resp.content
                        break
                    except Exception as exc:
                        last_err = exc
        except Exception as exc:
            last_err = exc
        if content is not None:
            break

    if content is None:
        raise RuntimeError(
            f"下载 WinDivert {WINDIVERT_VERSION} 失败（请检查网络或代理）：{last_err}"
        )

    archive_sha256 = hashlib.sha256(content).hexdigest()
    target_dir.mkdir(parents=True, exist_ok=True)

    extracted_blobs: dict[str, bytes] = {}
    wanted = {"windivert.dll": "WinDivert.dll", "windivert64.sys": "WinDivert64.sys"}
    with zipfile.ZipFile(io.BytesIO(content)) as zf:
        for info in zf.infolist():
            norm = info.filename.replace("\\", "/")
            # 只提取 x64 目录下的签名驱动和动态库，同时防范 zip-slip
            if "/x64/" not in f"/{norm.lower()}":
                continue
            base = Path(norm).name.lower()
            if base in wanted:
                extracted_blobs[wanted[base]] = zf.read(info)

    if not {"WinDivert.dll", "WinDivert64.sys"}.issubset(extracted_blobs.keys()):
        raise RuntimeError(
            f"WinDivert 压缩包缺少预期文件，仅找到：{sorted(extracted_blobs.keys())}"
        )

    # 强制校验官方 SHA-256，校验通过后再落盘
    for fname, raw_bytes in extracted_blobs.items():
        actual = hashlib.sha256(raw_bytes).hexdigest().lower()
        expected = EXPECTED_WINDIVERT_SHA256.get(fname)
        if expected and actual != expected:
            raise RuntimeError(
                f"安全校验失败：{fname} SHA-256 不匹配！期望 {expected}，实际 {actual}"
            )

    for fname, raw_bytes in extracted_blobs.items():
        (target_dir / fname).write_bytes(raw_bytes)

    return dll_path, archive_sha256
