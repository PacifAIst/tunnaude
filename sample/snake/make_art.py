#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Generate the 4 snake sprites in art/ as 16x16 RGBA PNGs - standard library only (zlib + struct), no
Pillow needed. The pixels are deterministic. The file bytes match only with the same zlib build: Python
builds that use zlib-ng (e.g. 3.14 on Windows) compress the same pixels to different bytes.

    python make_art.py          # writes art/head.png, body.png, apple.png, wall.png
"""
from __future__ import annotations

import struct
import zlib
from pathlib import Path

N = 16
CLEAR = (0, 0, 0, 0)
ART = Path(__file__).resolve().parent / "art"


def png_bytes(pixels: list[list[tuple[int, int, int, int]]]) -> bytes:
    """Encode rows of RGBA tuples as a PNG (colour type 6, 8 bits, no interlace)."""
    h, w = len(pixels), len(pixels[0])
    raw = b"".join(b"\x00" + bytes(c for px in row for c in px) for row in pixels)

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def canvas(fill=CLEAR):
    return [[fill for _ in range(N)] for _ in range(N)]


def head():
    g, dark, white, black, tongue = (60, 179, 75, 255), (30, 110, 45, 255), (250, 250, 250, 255), \
        (20, 20, 20, 255), (220, 40, 60, 255)
    px = canvas()
    for y in range(N):
        for x in range(N):
            corner = (x in (0, 15) and y in (0, 1, 14, 15)) or (y in (0, 15) and x in (0, 1, 14, 15))
            if not corner:
                px[y][x] = dark if x in (0, 15) or y in (0, 15) else g
    for ex in (3, 10):                       # two eyes looking forward (up)
        for dy in range(3):
            for dx in range(3):
                px[3 + dy][ex + dx] = white
        px[3][ex + 1] = black
        px[4][ex + 1] = black
    for y in (12, 13):                       # nostrils
        px[y][6] = px[y][9] = dark
    px[0][7] = px[0][8] = tongue
    return px


def body():
    g, dark, scale = (60, 179, 75, 255), (30, 110, 45, 255), (45, 145, 60, 255)
    px = canvas()
    for y in range(1, 15):
        for x in range(1, 15):
            px[y][x] = dark if x in (1, 14) or y in (1, 14) else g
    for y in range(3, 13, 4):                # diamond scale pattern
        for x in range(3, 13, 4):
            px[y][x + 1] = px[y + 1][x] = px[y + 1][x + 2] = px[y + 2][x + 1] = scale
    return px


def apple():
    red, shade, shine, stem, leaf = (214, 40, 40, 255), (150, 20, 25, 255), (255, 170, 170, 255), \
        (110, 70, 30, 255), (70, 170, 60, 255)
    px = canvas()
    cx, cy, r = 7.5, 9.0, 6.2
    for y in range(N):
        for x in range(N):
            d = ((x - cx) ** 2 + (y - cy) ** 2) ** 0.5
            if d <= r:
                px[y][x] = shade if d > r - 1.2 or (x > cx + 2 and y > cy + 1) else red
    px[6][5] = px[6][6] = px[7][5] = shine
    for y in range(1, 4):
        px[y][8] = stem
    for x, y in ((9, 2), (10, 1), (11, 1), (10, 2), (12, 2)):
        px[y][x] = leaf
    return px


def wall():
    brick, edge, mortar = (165, 75, 45, 255), (120, 50, 30, 255), (190, 185, 175, 255)
    px = canvas(mortar)
    for row in range(4):                     # 4 courses of bricks, offset every other course
        y0, off = row * 4, 0 if row % 2 == 0 else 4
        for y in range(y0, y0 + 3):
            for x in range(N):
                if (x + off) % 8 != 7:
                    px[y][x] = edge if y == y0 + 2 else brick
    return px


SPRITES = {"head.png": head, "body.png": body, "apple.png": apple, "wall.png": wall}


def main() -> None:
    ART.mkdir(exist_ok=True)
    for name, fn in SPRITES.items():
        data = png_bytes(fn())
        (ART / name).write_bytes(data)
        print(f"wrote art/{name} ({len(data)} bytes, {N}x{N})")


if __name__ == "__main__":
    main()
