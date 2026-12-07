#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Check the snake sprites before you ask Claude to use them: each PNG must be valid, within this
sample's 4 KB budget, and small enough for the transfer path Claude will actually get.

    python verify.py                                   # looks for Tunnaude's config.json two folders up
    python verify.py --config C:/path/to/tunnaude/config.json

Standard library only. Prints, per file, the path it takes today (on claude.ai: the Base64 fallback,
because claude.ai doesn't offer native file transfer to custom connectors - checked 2026-12-07) and
the path it would take once native transfer is offered.
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
SAMPLE_BUDGET = 4 * 1024
DEFAULTS = {"max_inline_bytes": 1024 * 1024, "max_upload_bytes": 95_000_000, "native_file_transfer": "auto"}


def kb(n: int) -> str:
    return f"{n / 1048576:.1f} MiB" if n >= 1048576 else f"{n / 1024:.1f} KB"


def png_info(data: bytes) -> tuple[int, int]:
    """Validate PNG structure (signature, chunk CRCs, IDAT inflates to the right size); return (w, h)."""
    try:
        return _png_info(data)
    except (struct.error, zlib.error, IndexError) as e:
        raise ValueError(f"truncated or corrupt ({e.__class__.__name__})") from None


def _png_info(data: bytes) -> tuple[int, int]:
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("not a PNG")
    pos, w, h, idat, bpp = 8, 0, 0, b"", 4
    while pos < len(data):
        (length,) = struct.unpack(">I", data[pos:pos + 4])
        kind, body = data[pos + 4:pos + 8], data[pos + 8:pos + 8 + length]
        (crc,) = struct.unpack(">I", data[pos + 8 + length:pos + 12 + length])
        if zlib.crc32(kind + body) & 0xFFFFFFFF != crc:
            raise ValueError(f"bad CRC in {kind.decode(errors='replace')} chunk")
        if kind == b"IHDR":
            w, h, depth, ctype = struct.unpack(">IIBB", body[:10])
            bpp = {6: 4, 2: 3, 0: 1, 4: 2, 3: 1}.get(ctype, 4) * max(1, depth // 8)
        elif kind == b"IDAT":
            idat += body
        elif kind == b"IEND":
            break
        pos += 12 + length
    if len(zlib.decompress(idat)) != h * (1 + w * bpp):
        raise ValueError("image data has the wrong size")
    return w, h


def load_settings(config: Path | None) -> tuple[dict, str, bool, str]:
    """(settings, where they came from, NATIVE_FT_AVAILABLE, flags date)."""
    candidates = [config] if config else [HERE.parent.parent / "config.json"]
    settings, source = dict(DEFAULTS), "Tunnaude defaults (no config.json found; pass --config)"
    for c in candidates:
        if c and c.is_file():
            raw = json.loads(c.read_text(encoding="utf-8"))
            for k in DEFAULTS:
                if k in raw:
                    settings[k] = raw[k]
            if isinstance(settings["native_file_transfer"], bool):
                settings["native_file_transfer"] = "auto" if settings["native_file_transfer"] else "off"
            source = str(c.resolve())
    native, checked = False, "2026-12-07"
    flags_dir = (config.resolve().parent if config else HERE.parent.parent)
    if (flags_dir / "flags.py").is_file():
        sys.path.insert(0, str(flags_dir))
        try:
            import flags  # noqa: PLC0415
            native, checked = flags.NATIVE_FT_AVAILABLE, flags.CHECKED_ON
        except Exception:  # noqa: BLE001
            pass
    return settings, source, native, checked


def main() -> int:
    try:
        sys.stdout.reconfigure(errors="replace")          # the arrows on old Windows consoles
    except (AttributeError, ValueError):
        pass
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", type=Path, help="Tunnaude's config.json")
    ap.add_argument("--art", type=Path, default=HERE / "art")
    a = ap.parse_args()
    settings, source, native_on_claude, checked = load_settings(a.config)
    inline, upload, mode = settings["max_inline_bytes"], settings["max_upload_bytes"], settings["native_file_transfer"]
    print(f"Snake art check - limits from {source}")
    print(f"  Base64 fallback limit (max_inline_bytes): {kb(inline)}   native_file_transfer: {mode}")
    if native_on_claude:
        print("  flags.NATIVE_FT_AVAILABLE = True: claude.ai declares native transfer, Base64 is the fallback")
    else:
        print(f"  on claude.ai today (checked {checked}): custom connectors get the Base64 fallback only")
    files = sorted(a.art.glob("*.png"))
    if not files:
        print(f"No PNG files in {a.art}. Run: python make_art.py")
        return 1
    problems = 0
    for f in files:
        data = f.read_bytes()
        name, size = f"{a.art.name}/{f.name}", len(data)
        try:
            w, h = png_info(data)
            shape = f"{w}x{h}"
        except ValueError as e:
            print(f"  {name} ({kb(size)}) -> INVALID PNG: {e}")
            problems += 1
            continue
        budget = "" if size <= SAMPLE_BUDGET else f"  [over the sample's {kb(SAMPLE_BUDGET)} budget]"
        problems += bool(budget)
        if mode == "off":
            route = ("Base64 fallback (native is off in config)" if size <= inline
                     else "too large for fallback (and native is off in config)")
        elif size > inline:
            route = ("too large for fallback; native FT when available" if size <= upload
                     else "too large for fallback and for native uploads")
        elif native_on_claude or mode == "on":
            route = "native FT; Base64 fallback if a client lacks it"
        else:
            route = "Base64 fallback today; native FT when available"
        if size > inline and not native_on_claude:
            problems += 1
        print(f"  {name} ({kb(size)}, {shape}) \u2192 {route}{budget}")
    if problems:
        print(f"{problems} problem(s): these files won't reach Claude today. Make them smaller or copy them by hand.")
        return 1
    print(f"All {len(files)} files pass and fit the path Claude gets today.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
