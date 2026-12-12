"""高分抗锯齿 SmartTun 应用图标生成器（多尺寸 .ico + 托盘图标 + 网页 favicon）。

彻底告别浏览器默认的灰白地球图标 🌐：
在 Windows 任务栏、窗口标题栏、系统托盘和快捷方式中统一呈现专属蓝绿渐变分流徽标。
"""

from __future__ import annotations

import ctypes
import hashlib
import io
import sys
import threading
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ICON_CACHE_FILENAME = "smarttun.ico"
_EXE_ICON_CACHE_LOCK = threading.Lock()
_EXE_ICON_PNG_CACHE: dict[str, bytes] = {}


def render_app_icon_rgba(size: int = 256, *, state: str = "active") -> Image.Image:
    """绘制 4 倍超采样抗锯齿圆角方形（Squircle）现代桌面应用图标。"""
    scale = 4
    s = size * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # 现代渐变底色（按状态微调，默认任务栏图标使用蓝→翠绿品牌主色）
    palettes = {
        "brand": ((37, 99, 235), (16, 185, 129)),          # 品牌蓝 -> 翠绿
        "active": ((14, 165, 233), (16, 185, 129)),        # 天蓝 -> 翠绿（生效）
        "waiting_upstream": ((245, 158, 11), (234, 88, 12)),  # 琥珀 -> 橙（等待 v2rayN）
        "companion_standby": ((100, 116, 139), (148, 163, 184)),  # 柔和灰蓝（伴生待机）
        "readonly": ((59, 130, 246), (99, 102, 241)),      # 蓝 -> 靛蓝（只读）
        "paused": ((100, 116, 139), (71, 85, 105)),        # 深灰（暂停）
        "stopped": ((100, 116, 139), (71, 85, 105)),
    }
    c1, c2 = palettes.get(state, palettes["brand"])

    # 生成对角线渐变背景图 + 圆角矩形遮罩
    pad = int(s * 0.06)
    radius = int(s * 0.24)
    grad = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    g_px = grad.load()
    denom = float(max(1, 2 * (s - 1)))
    for y in range(s):
        for x in range(s):
            t = (x + y) / denom
            r = int(c1[0] + (c2[0] - c1[0]) * t)
            g = int(c1[1] + (c2[1] - c1[1]) * t)
            b = int(c1[2] + (c2[2] - c1[2]) * t)
            g_px[x, y] = (r, g, b, 255)

    mask = Image.new("L", (s, s), 0)
    mdraw = ImageDraw.Draw(mask)
    mdraw.rounded_rectangle((pad, pad, s - pad, s - pad), radius=radius, fill=255)
    img.paste(grad, (0, 0), mask)

    # 细腻内描边高光（Windows 11 Fluent 玻璃质感）
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle(
        (pad + scale * 2, pad + scale * 2, s - pad - scale * 2, s - pad - scale * 2),
        radius=max(4, radius - scale * 2),
        outline=(255, 255, 255, 72),
        width=max(2, scale * 2),
    )

    # 中心绘制极具辨识度的“单进程精准分流”白色几何图形：
    # 左侧主干进入 -> 分叉出一条高亮直通线 + 一条圆点代理节点
    stroke = max(6, int(s * 0.085))
    white = (255, 255, 255, 245)
    soft_white = (255, 255, 255, 165)

    # 下方柔和直连折线
    p_in = (int(s * 0.25), int(s * 0.62))
    p_mid = (int(s * 0.48), int(s * 0.62))
    p_low = (int(s * 0.74), int(s * 0.68))
    draw.line([p_in, p_mid, p_low], fill=soft_white, width=stroke, joint="curve")

    # 上方高亮分流主路径（弯折指向右上核心节点）
    p_top = (int(s * 0.71), int(s * 0.34))
    draw.line([p_in, (int(s * 0.45), int(s * 0.56)), p_top], fill=white, width=stroke, joint="curve")

    # 端点圆润封口 + 右上明亮圆环节点
    def _circle(center: tuple[int, int], rad: int, fill: tuple[int, int, int, int]) -> None:
        cx, cy = center
        draw.ellipse((cx - rad, cy - rad, cx + rad, cy + rad), fill=fill)

    _circle(p_in, stroke // 2, white)
    _circle(p_low, stroke // 2, soft_white)
    node_r = int(s * 0.115)
    _circle(p_top, node_r, white)
    _circle(p_top, int(node_r * 0.44), (c2[0], c2[1], c2[2], 255))

    return img.resize((size, size), Image.Resampling.LANCZOS)


def ensure_app_ico(target_dir: Path) -> Path:
    """在运行目录缓存多分辨率 Windows `.ico` 文件（16/24/32/48/64/128/256），供任务栏与标题栏使用。"""
    target_dir.mkdir(parents=True, exist_ok=True)
    ico_path = target_dir / ICON_CACHE_FILENAME
    if ico_path.exists() and ico_path.stat().st_size > 1000:
        return ico_path

    base = render_app_icon_rgba(256, state="brand")
    base.save(
        ico_path,
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    return ico_path


def render_favicon_png_bytes() -> bytes:
    """生成 64x64 PNG 图标字节流，供浏览器直接访问 `127.0.0.1:17890` 时也显示品牌图标。"""
    img = render_app_icon_rgba(64, state="brand")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _render_monogram_png(exe_name: str, size: int = 32) -> bytes:
    """当目标进程无法提取内嵌图标时，生成高质感彩色首字母圆角图标。"""
    clean = (exe_name or "?").removesuffix(".exe").strip()
    letter = (clean[0] if clean else "?").upper()
    digest = hashlib.md5(clean.lower().encode("utf-8")).digest()
    palette = (
        (37, 99, 235),
        (16, 185, 129),
        (124, 58, 237),
        (14, 165, 233),
        (234, 88, 12),
        (219, 39, 119),
        (79, 70, 229),
    )
    r, g, b = palette[digest[0] % len(palette)]

    scale = 2
    s = size * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle((2, 2, s - 2, s - 2), radius=int(s * 0.24), fill=(r, g, b, 235))
    try:
        font = ImageFont.truetype("segoeuib.ttf", int(s * 0.52))
    except Exception:
        font = ImageFont.load_default()
    bbox = draw.textbbox((0, 0), letter, font=font)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    draw.text(
        ((s - tw) / 2 - bbox[0], (s - th) / 2 - bbox[1]),
        letter,
        fill=(255, 255, 255, 255),
        font=font,
    )
    out = img.resize((size, size), Image.Resampling.LANCZOS)
    buf = io.BytesIO()
    out.save(buf, format="PNG")
    return buf.getvalue()


def _extract_windows_exe_icon_png(exe_path: str, size: int = 32) -> bytes | None:
    """纯 Win32 API (`ExtractIconExW` + `GetDIBits`) 从任意 `.exe` 提取真实高清 RGBA 图标。"""
    if sys.platform != "win32" or not exe_path or not Path(exe_path).exists():
        return None

    class ICONINFO(ctypes.Structure):
        _fields_ = [
            ("fIcon", ctypes.c_int),
            ("xHotspot", ctypes.c_uint32),
            ("yHotspot", ctypes.c_uint32),
            ("hbmMask", ctypes.c_void_p),
            ("hbmColor", ctypes.c_void_p),
        ]

    class BITMAP(ctypes.Structure):
        _fields_ = [
            ("bmType", ctypes.c_long),
            ("bmWidth", ctypes.c_long),
            ("bmHeight", ctypes.c_long),
            ("bmWidthBytes", ctypes.c_long),
            ("bmPlanes", ctypes.c_uint16),
            ("bmBitsPixel", ctypes.c_uint16),
            ("bmBits", ctypes.c_void_p),
        ]

    class BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [
            ("biSize", ctypes.c_uint32),
            ("biWidth", ctypes.c_long),
            ("biHeight", ctypes.c_long),
            ("biPlanes", ctypes.c_uint16),
            ("biBitCount", ctypes.c_uint16),
            ("biCompression", ctypes.c_uint32),
            ("biSizeImage", ctypes.c_uint32),
            ("biXPelsPerMeter", ctypes.c_long),
            ("biYPelsPerMeter", ctypes.c_long),
            ("biClrUsed", ctypes.c_uint32),
            ("biClrImportant", ctypes.c_uint32),
        ]

    shell32 = ctypes.windll.shell32
    user32 = ctypes.windll.user32
    gdi32 = ctypes.windll.gdi32

    # 显式声明 64 位指针参数，防止 Win64 句柄截断
    shell32.ExtractIconExW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_uint,
    ]
    shell32.ExtractIconExW.restype = ctypes.c_uint
    user32.GetIconInfo.argtypes = [ctypes.c_void_p, ctypes.POINTER(ICONINFO)]
    user32.GetIconInfo.restype = ctypes.c_int
    user32.DestroyIcon.argtypes = [ctypes.c_void_p]
    user32.GetDC.argtypes = [ctypes.c_void_p]
    user32.GetDC.restype = ctypes.c_void_p
    user32.ReleaseDC.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    gdi32.GetObjectW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
    gdi32.GetObjectW.restype = ctypes.c_int
    gdi32.GetDIBits.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint,
        ctypes.c_uint,
        ctypes.c_void_p,
        ctypes.POINTER(BITMAPINFOHEADER),
        ctypes.c_uint,
    ]
    gdi32.GetDIBits.restype = ctypes.c_int
    gdi32.DeleteObject.argtypes = [ctypes.c_void_p]

    hicon_large = ctypes.c_void_p(0)
    count = shell32.ExtractIconExW(exe_path, 0, ctypes.byref(hicon_large), None, 1)
    if count == 0 or not hicon_large.value:
        return None

    icon_info = ICONINFO()
    hdc = None
    try:
        if not user32.GetIconInfo(hicon_large, ctypes.byref(icon_info)):
            return None
        if not icon_info.hbmColor:
            return None

        bmp = BITMAP()
        if gdi32.GetObjectW(icon_info.hbmColor, ctypes.sizeof(bmp), ctypes.byref(bmp)) == 0:
            return None
        w, h = int(bmp.bmWidth), int(bmp.bmHeight)
        if w <= 0 or h <= 0 or w > 512 or h > 512:
            return None

        bmi = BITMAPINFOHEADER()
        bmi.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        bmi.biWidth = w
        bmi.biHeight = -h  # 自顶向下扫描行
        bmi.biPlanes = 1
        bmi.biBitCount = 32
        bmi.biCompression = 0  # BI_RGB

        color_buf = ctypes.create_string_buffer(w * h * 4)
        hdc = user32.GetDC(None)
        if not gdi32.GetDIBits(hdc, icon_info.hbmColor, 0, h, color_buf, ctypes.byref(bmi), 0):
            return None

        img = Image.frombuffer("RGBA", (w, h), color_buf.raw, "raw", "BGRA", 0, 1).copy()

        # 兼容老式 24-bit 图标（Alpha 全 0 时从 hbmMask 恢复透明度）
        alpha_extrema = img.getchannel("A").getextrema()
        if alpha_extrema == (0, 0) and icon_info.hbmMask:
            mask_buf = ctypes.create_string_buffer(w * h * 4)
            if gdi32.GetDIBits(hdc, icon_info.hbmMask, 0, h, mask_buf, ctypes.byref(bmi), 0):
                mask_img = Image.frombuffer("RGBA", (w, h), mask_buf.raw, "raw", "BGRA", 0, 1)
                # 掩码黑色(0)=不透明(255)，白色(255)=透明(0)
                inv_alpha = mask_img.getchannel("R").point(lambda v: 0 if v > 128 else 255)
                img.putalpha(inv_alpha)

        if (w, h) != (size, size):
            img = img.resize((size, size), Image.Resampling.LANCZOS)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return buf.getvalue()
    except Exception:
        return None
    finally:
        if hdc:
            user32.ReleaseDC(None, hdc)
        if icon_info.hbmColor:
            gdi32.DeleteObject(icon_info.hbmColor)
        if icon_info.hbmMask:
            gdi32.DeleteObject(icon_info.hbmMask)
        user32.DestroyIcon(hicon_large)


def get_exe_icon_png(exe_name: str, exe_path: str | None = None, *, size: int = 32) -> bytes:
    """获取软件真实 `.exe` 图标 PNG（带内存缓存，提取不到时自动回退高质感首字母图标）。"""
    cache_key = f"{(exe_path or exe_name).lower()}:{size}"
    with _EXE_ICON_CACHE_LOCK:
        cached = _EXE_ICON_PNG_CACHE.get(cache_key)
        if cached is not None:
            return cached

    png = _extract_windows_exe_icon_png(exe_path, size=size) if exe_path else None
    if png is None:
        png = _render_monogram_png(exe_name, size=size)

    with _EXE_ICON_CACHE_LOCK:
        if len(_EXE_ICON_PNG_CACHE) > 512:
            _EXE_ICON_PNG_CACHE.clear()
        _EXE_ICON_PNG_CACHE[cache_key] = png
    return png

