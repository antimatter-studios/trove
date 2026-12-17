#!/usr/bin/env python3
"""Check the iOS AppIcon.appiconset PNGs.

App Store requires every app icon to be an opaque square with no alpha channel;
the OS applies the rounded corner mask itself. The icons are rendered from
docs/icons/trove-macos.svg with a full-bleed dark background, so each corner
pixel must be dark and opaque.
"""
import json
import struct
import sys
import zlib
from pathlib import Path

APP_DIR = Path(__file__).resolve().parents[2]
ICON_DIR = APP_DIR / "src-tauri/gen/apple/Assets.xcassets/AppIcon.appiconset"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def decode_rgb(png_path):
    """Decode an 8-bit non-interlaced RGB PNG to a list of rows."""
    data = png_path.read_bytes()
    if not data.startswith(PNG_SIGNATURE):
        raise ValueError("not a PNG file")
    pos = len(PNG_SIGNATURE)
    width = height = None
    idat = bytearray()
    while pos < len(data):
        if pos + 8 > len(data):
            raise ValueError("truncated PNG chunk")
        length, kind = struct.unpack(">I4s", data[pos:pos + 8])
        chunk = data[pos + 8:pos + 8 + length]
        pos += 12 + length
        if kind == b"IHDR":
            width, height, bit_depth, color_type, compression, filter_method, interlace = (
                struct.unpack(">IIBBBBB", chunk)
            )
            if (bit_depth, color_type, compression, filter_method, interlace) != (8, 2, 0, 0, 0):
                raise ValueError(
                    f"expected 8-bit non-interlaced RGB, got "
                    f"depth={bit_depth} color_type={color_type} interlace={interlace}"
                )
        elif kind == b"tRNS":
            raise ValueError("tRNS chunk present: image is not opaque")
        elif kind == b"IDAT":
            idat.extend(chunk)
        elif kind == b"IEND":
            break
    if width is None:
        raise ValueError("missing IHDR chunk")

    raw = zlib.decompress(bytes(idat))
    stride = width * 3
    if len(raw) != (stride + 1) * height:
        raise ValueError("unexpected decompressed image size")
    rows = []
    previous = bytearray(stride)
    offset = 0
    for _ in range(height):
        filter_type = raw[offset]
        offset += 1
        row = bytearray(raw[offset:offset + stride])
        offset += stride
        if filter_type == 1:  # Sub
            for i in range(3, stride):
                row[i] = (row[i] + row[i - 3]) & 0xFF
        elif filter_type == 2:  # Up
            for i in range(stride):
                row[i] = (row[i] + previous[i]) & 0xFF
        elif filter_type == 3:  # Average
            for i in range(stride):
                left = row[i - 3] if i >= 3 else 0
                row[i] = (row[i] + ((left + previous[i]) >> 1)) & 0xFF
        elif filter_type == 4:  # Paeth
            for i in range(stride):
                left = row[i - 3] if i >= 3 else 0
                up = previous[i]
                upper_left = previous[i - 3] if i >= 3 else 0
                p = left + up - upper_left
                pa, pb, pc = abs(p - left), abs(p - up), abs(p - upper_left)
                predictor = left if pa <= pb and pa <= pc else (up if pb <= pc else upper_left)
                row[i] = (row[i] + predictor) & 0xFF
        elif filter_type != 0:
            raise ValueError(f"unsupported PNG filter type {filter_type}")
        rows.append(row)
        previous = row
    return width, height, rows


def check():
    contents = json.loads((ICON_DIR / "Contents.json").read_text())
    images = contents["images"]
    expected = {}
    for image in images:
        name = image["filename"]
        base = float(image["size"].split("x")[0])
        scale = int(image["scale"].rstrip("x"))
        size = round(base * scale)
        if name in expected:
            raise AssertionError(f"duplicate Contents.json filename {name}")
        expected[name] = size

    actual = {p.name for p in ICON_DIR.glob("*.png")}
    if actual != set(expected):
        missing = sorted(set(expected) - actual)
        extra = sorted(actual - set(expected))
        raise AssertionError(f"icon set mismatch: missing={missing} extra={extra}")
    if len(expected) != 18:
        raise AssertionError(f"expected 18 app icons, found {len(expected)}")

    for name, size in sorted(expected.items()):
        width, height, rows = decode_rgb(ICON_DIR / name)
        if (width, height) != (size, size):
            raise AssertionError(f"{name}: {width}x{height}, expected {size}x{size}")
        corners = [
            rows[0][0:3],
            rows[0][-3:],
            rows[-1][0:3],
            rows[-1][-3:],
        ]
        for corner in corners:
            if max(corner) >= 48:
                raise AssertionError(
                    f"{name}: corner pixel {tuple(corner)} is not the dark background"
                )
    print(f"OK: {len(expected)} opaque RGB iOS app icons ({ICON_DIR})")


if __name__ == "__main__":
    try:
        check()
    except (AssertionError, ValueError, OSError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
