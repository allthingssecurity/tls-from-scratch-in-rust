#!/usr/bin/env python3
"""Chapter 2's picture: a padlock drawn pixel by pixel, and a PNG writer.

  python3 picture.py draw padlock.pgm         # 256 x 256 greyscale pixels
  python3 picture.py png in.pgm out.png       # any 8-bit greyscale PGM -> PNG

A PGM file is a short text header ("P5", width, height, 255) and then one
byte per pixel, row by row: 0 is black, 255 is white. Python's standard
library only, so it runs wherever python3 does.
"""
import re
import struct
import sys
import zlib

W = H = 256
WHITE, INK, GREY = 255, 38, 150


def padlock():
    px = bytearray([WHITE] * (W * H))

    def put(x, y, v):
        if 0 <= x < W and 0 <= y < H:
            px[y * W + x] = v

    # the shackle: a thick upside-down U
    cx, cy, r_out, r_in = 128, 104, 62, 40
    for y in range(30, 132):
        for x in range(60, 197):
            d2 = (x - cx) ** 2 + (y - cy) ** 2
            arc = y <= cy and r_in ** 2 <= d2 <= r_out ** 2
            legs = y > cy and (66 <= x <= 88 or 168 <= x <= 190)
            if arc or legs:
                put(x, y, GREY)
    # the body: a rounded rectangle
    x0, y0, x1, y1, rad = 40, 124, 216, 236, 14
    for y in range(y0, y1):
        for x in range(x0, x1):
            dx = max(x0 + rad - x, 0, x - (x1 - rad - 1))
            dy = max(y0 + rad - y, 0, y - (y1 - rad - 1))
            if dx * dx + dy * dy <= rad * rad:
                put(x, y, INK)
    # the keyhole: a circle and a slot below it
    for y in range(150, 212):
        for x in range(100, 157):
            if (x - 128) ** 2 + (y - 164) ** 2 <= 14 ** 2:
                put(x, y, WHITE)
            if 121 <= x <= 135 and 164 <= y <= 206:
                put(x, y, WHITE)
    return bytes(px)


def read_pgm(path):
    data = open(path, "rb").read()
    # exactly one whitespace byte after 255: the pixels may start with any byte
    m = re.match(rb"P5\s+(\d+)\s+(\d+)\s+255\s", data)
    assert m, "need an 8-bit greyscale (P5) PGM"
    w, h = int(m.group(1)), int(m.group(2))
    return w, h, data[m.end():m.end() + w * h]


def write_png(path, w, h, pixels):
    def chunk(kind, body):
        crc = zlib.crc32(kind + body) & 0xFFFFFFFF
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", crc)

    # each row starts with filter byte 0 (none)
    raw = b"".join(b"\0" + pixels[y * w:(y + 1) * w] for y in range(h))
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0)  # 8-bit greyscale
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
                + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


if __name__ == "__main__":
    if sys.argv[1:2] == ["draw"]:
        with open(sys.argv[2], "wb") as f:
            f.write(b"P5\n%d %d\n255\n" % (W, H) + padlock())
    elif sys.argv[1:2] == ["png"]:
        write_png(sys.argv[3], *read_pgm(sys.argv[2]))
    else:
        sys.exit(__doc__)
