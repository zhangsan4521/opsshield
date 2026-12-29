"""Generate OpsShield desktop icons (SVG, 256x256 PNG, Windows ICO) using pure Python stdlib."""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

ASSETS_DIR = Path(__file__).resolve().parent / "assets"

SVG_CONTENT = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="256" height="256">
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#141923"/>
      <stop offset="100%" stop-color="#0B0F17"/>
    </linearGradient>
    <linearGradient id="shield" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#38BDF8"/>
      <stop offset="55%" stop-color="#0EA5E9"/>
      <stop offset="100%" stop-color="#10B981"/>
    </linearGradient>
    <linearGradient id="inner" x1="0%" y1="0%" x2="0%" y2="100%">
      <stop offset="0%" stop-color="#162133"/>
      <stop offset="100%" stop-color="#0D1420"/>
    </linearGradient>
  </defs>
  <rect x="8" y="8" width="240" height="240" rx="52" fill="url(#bg)" stroke="#243044" stroke-width="4"/>
  <path d="M128 38 L202 68 L202 124 C202 170 169 202 128 218 C87 202 54 170 54 124 L54 68 Z" fill="url(#shield)"/>
  <path d="M128 52 L188 76 L188 123 C188 162 160 189 128 203 C96 189 68 162 68 123 L68 76 Z" fill="url(#inner)"/>
  <path d="M102 128 L120 146 L158 106" fill="none" stroke="#34D399" stroke-width="14" stroke-linecap="round" stroke-linejoin="round"/>
  <circle cx="128" cy="79" r="5" fill="#38BDF8"/>
</svg>
"""


def _clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return lo if v < lo else (hi if v > hi else v)


def _lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def _lerp_rgb(c1: tuple[float, float, float], c2: tuple[float, float, float], t: float) -> tuple[float, float, float]:
    return (_lerp(c1[0], c2[0], t), _lerp(c1[1], c2[1], t), _lerp(c1[2], c2[2], t))


def _blend(dst: tuple[float, float, float, float], src: tuple[float, float, float, float]) -> tuple[float, float, float, float]:
    sa = src[3]
    if sa <= 0.0:
        return dst
    da = dst[3]
    oa = sa + da * (1.0 - sa)
    if oa <= 0.0:
        return (0.0, 0.0, 0.0, 0.0)
    r = (src[0] * sa + dst[0] * da * (1.0 - sa)) / oa
    g = (src[1] * sa + dst[1] * da * (1.0 - sa)) / oa
    b = (src[2] * sa + dst[2] * da * (1.0 - sa)) / oa
    return (r, g, b, oa)


def _sd_rounded_rect(x: float, y: float, cx: float, cy: float, hw: float, hh: float, r: float) -> float:
    dx = abs(x - cx) - (hw - r)
    dy = abs(y - cy) - (hh - r)
    return math.hypot(max(dx, 0.0), max(dy, 0.0)) + min(max(dx, dy), 0.0) - r


def _sd_shield(x: float, y: float, scale: float) -> float:
    """Approximate signed distance to a symmetric shield centered at (128, 128)."""
    nx = abs(x - 128.0) / scale
    ny = (y - 128.0) / scale

    # Shield profile half-width as a smooth function of normalized y in [-90, 90]
    top_y = -90.0
    bot_y = 90.0
    shoulder_y = -60.0
    curve_start_y = -4.0

    # Top sloped edge from (0, -90) to (74, -60)
    # Distance to polygon edges for clean anti-aliased rendering
    pts: list[tuple[float, float]] = [(0.0, top_y), (74.0, shoulder_y), (74.0, curve_start_y)]
    steps = 20
    for i in range(1, steps + 1):
        t = i / steps
        # Cubic ease inward to the tip
        px = 74.0 * ((1.0 - t) ** 1.35)
        py = _lerp(curve_start_y, bot_y, t)
        if i == steps:
            px = 0.0
        pts.append((px, py))

    # Minimum distance to polyline segments
    min_d = 1e9
    for (x1, y1), (x2, y2) in zip(pts, pts[1:]):
        vx, vy = x2 - x1, y2 - y1
        wx, wy = nx - x1, ny - y1
        seg_len2 = vx * vx + vy * vy
        t = _clamp((wx * vx + wy * vy) / seg_len2) if seg_len2 > 0 else 0.0
        cx, cy = x1 + t * vx, y1 + t * vy
        d = math.hypot(nx - cx, ny - cy)
        if d < min_d:
            min_d = d

    # Inside test via piecewise right boundary
    inside = False
    if top_y <= ny <= bot_y:
        if ny <= shoulder_y:
            right_x = _lerp(0.0, 74.0, (ny - top_y) / (shoulder_y - top_y))
        elif ny <= curve_start_y:
            right_x = 74.0
        else:
            t = (ny - curve_start_y) / (bot_y - curve_start_y)
            right_x = 74.0 * ((1.0 - t) ** 1.35)
        inside = nx <= right_x

    return (-min_d if inside else min_d) * scale


def _dist_segment(px: float, py: float, x1: float, y1: float, x2: float, y2: float) -> float:
    vx, vy = x2 - x1, y2 - y1
    wx, wy = px - x1, py - y1
    l2 = vx * vx + vy * vy
    t = _clamp((wx * vx + wy * vy) / l2) if l2 > 0 else 0.0
    return math.hypot(px - (x1 + t * vx), py - (y1 + t * vy))


def _render_png(size: int = 256) -> bytes:
    """Render an anti-aliased RGBA PNG of the OpsShield icon."""
    raw = bytearray()
    inv = 256.0 / size
    aa = max(1.0, inv * 1.1)

    for py in range(size):
        raw.append(0)  # PNG filter type 0 (None)
        y = (py + 0.5) * inv
        for px in range(size):
            x = (px + 0.5) * inv
            color: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0)

            # 1. Rounded square precision-graphite base
            d_bg = _sd_rounded_rect(x, y, 128.0, 128.0, 120.0, 120.0, 52.0)
            a_bg = _clamp(0.5 - d_bg / aa)
            if a_bg > 0.0:
                gt = _clamp((x + y) / 512.0)
                rgb = _lerp_rgb((20.0, 25.0, 35.0), (11.0, 15.0, 23.0), gt)
                # Subtle cyan corner glow
                glow = math.exp(-((x - 128.0) ** 2 + (y - 108.0) ** 2) / (2.0 * 78.0 ** 2))
                rgb = _lerp_rgb(rgb, (26.0, 62.0, 96.0), glow * 0.45)
                color = _blend(color, (rgb[0], rgb[1], rgb[2], a_bg))

            # 2. Outer subtle slate border
            d_border = abs(d_bg + 2.0) - 2.0
            a_border = _clamp(0.5 - d_border / aa)
            if a_border > 0.0 and d_bg <= 2.0:
                color = _blend(color, (38.0, 50.0, 72.0, a_border * 0.9))

            # 3. Outer cyan-emerald shield ring
            d_sh_outer = _sd_shield(x, y, 1.0)
            a_sh_outer = _clamp(0.5 - d_sh_outer / aa)
            if a_sh_outer > 0.0:
                st = _clamp(((x - 54.0) + (y - 38.0)) / 320.0)
                if st < 0.55:
                    srgb = _lerp_rgb((56.0, 189.0, 248.0), (14.0, 165.0, 233.0), st / 0.55)
                else:
                    srgb = _lerp_rgb((14.0, 165.0, 233.0), (16.0, 185.0, 129.0), (st - 0.55) / 0.45)
                color = _blend(color, (srgb[0], srgb[1], srgb[2], a_sh_outer))

            # 4. Inner dark shield body
            d_sh_inner = _sd_shield(x, y, 0.82)
            a_sh_inner = _clamp(0.5 - d_sh_inner / aa)
            if a_sh_inner > 0.0:
                it = _clamp((y - 52.0) / 150.0)
                irgb = _lerp_rgb((22.0, 33.0, 51.0), (13.0, 20.0, 32.0), it)
                color = _blend(color, (irgb[0], irgb[1], irgb[2], a_sh_inner))

            # 5. Crisp emerald checkmark
            d_chk = min(
                _dist_segment(x, y, 102.0, 128.0, 120.0, 146.0),
                _dist_segment(x, y, 120.0, 146.0, 158.0, 106.0),
            ) - 7.2
            a_chk = _clamp(0.5 - d_chk / aa)
            if a_chk > 0.0:
                color = _blend(color, (52.0, 211.0, 153.0, a_chk))

            # 6. Top accent dot inside shield
            d_dot = math.hypot(x - 128.0, y - 79.0) - 5.2
            a_dot = _clamp(0.5 - d_dot / aa)
            if a_dot > 0.0:
                color = _blend(color, (56.0, 189.0, 248.0, a_dot))

            r = int(_clamp(color[0] / 255.0) * 255.0 + 0.5)
            g = int(_clamp(color[1] / 255.0) * 255.0 + 0.5)
            b = int(_clamp(color[2] / 255.0) * 255.0 + 0.5)
            a = int(_clamp(color[3]) * 255.0 + 0.5)
            raw.extend((r, g, b, a))

    def _chunk(tag: bytes, payload: bytes) -> bytes:
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=9)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _wrap_ico(png_frames: list[tuple[int, bytes]]) -> bytes:
    """Wrap one or more PNG-encoded icon frames into a standard Windows .ico file."""
    count = len(png_frames)
    header = struct.pack("<HHH", 0, 1, count)
    offset = 6 + 16 * count
    entries = bytearray()
    payload = bytearray()
    for dim, data in png_frames:
        w = 0 if dim >= 256 else dim
        h = 0 if dim >= 256 else dim
        entries.extend(struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(data), offset))
        payload.extend(data)
        offset += len(data)
    return header + bytes(entries) + bytes(payload)


def main() -> None:
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    svg_path = ASSETS_DIR / "opsshield.svg"
    png_path = ASSETS_DIR / "opsshield.png"
    ico_path = ASSETS_DIR / "opsshield.ico"

    svg_path.write_text(SVG_CONTENT.strip() + "\n", encoding="utf-8", newline="\n")
    png_256 = _render_png(256)
    png_path.write_bytes(png_256)

    frames = [(dim, _render_png(dim)) for dim in (16, 32, 48, 64, 128)] + [(256, png_256)]
    ico_path.write_bytes(_wrap_ico(frames))

    print(f"Generated: {svg_path} ({svg_path.stat().st_size} B)")
    print(f"Generated: {png_path} ({png_path.stat().st_size} B)")
    print(f"Generated: {ico_path} ({ico_path.stat().st_size} B)")


if __name__ == "__main__":
    main()
