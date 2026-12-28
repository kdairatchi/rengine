#!/usr/bin/env python3
"""Generate the reNgine browser-extension toolbar icons.

Pure stdlib (no Pillow needed). Writes extension/icons/icon-{16,32,48,128}.png.
The mark is a filled acid-yellow square on a dark background — matches the
Prowlr tokens used in the popup + overlay. A thin inner square gives it the
'notch' tell so Chrome's dark + light chrome both read clearly.

Run once (or whenever the design changes):
    python3 scripts/build_extension_icons.py
Then rebuild the extension zip with:
    bash scripts/build_browser_extension.sh
"""

from __future__ import annotations

import binascii
import struct
import zlib
from pathlib import Path


BG = (11, 13, 16, 255)      # #0b0d10 — Prowlr bg
ACCENT = (215, 255, 0, 255) # #D7FF00 — acid yellow
MUTED = (31, 35, 40, 255)   # #1f2328 — border


def _chunk(tag: bytes, data: bytes) -> bytes:
    length = struct.pack(">I", len(data))
    crc = struct.pack(">I", binascii.crc32(tag + data) & 0xFFFFFFFF)
    return length + tag + data + crc


def make_png(size: int) -> bytes:
    # Design: rounded-feel dark bg, acid-yellow mark inset by ~25%,
    # a 1px MUTED stroke framing the mark.
    inset = max(2, size // 4)
    stroke_w = max(1, size // 16)

    pixels: list[tuple[int, int, int, int]] = []
    for y in range(size):
        row = []
        for x in range(size):
            in_mark = (
                inset <= x < size - inset and inset <= y < size - inset
            )
            on_stroke = (
                (inset - stroke_w) <= x < (size - inset + stroke_w)
                and (inset - stroke_w) <= y < (size - inset + stroke_w)
                and not in_mark
            )
            if in_mark:
                row.append(ACCENT)
            elif on_stroke:
                row.append(MUTED)
            else:
                row.append(BG)
        pixels.extend(row)

    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)  # 8-bit RGBA
    raw = bytearray()
    for y in range(size):
        raw.append(0)  # filter: None
        for x in range(size):
            r, g, b, a = pixels[y * size + x]
            raw.extend((r, g, b, a))
    idat = zlib.compress(bytes(raw), 9)
    return (
        sig
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", idat)
        + _chunk(b"IEND", b"")
    )


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    out_dir = root / "extension" / "icons"
    out_dir.mkdir(parents=True, exist_ok=True)
    for size in (16, 32, 48, 128):
        path = out_dir / f"icon-{size}.png"
        path.write_bytes(make_png(size))
        print(f"wrote {path}  ({path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
