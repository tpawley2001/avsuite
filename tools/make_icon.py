#!/usr/bin/env python3
"""Generate the AVSuite application icon as a 32x32 32-bit ICO.

Written by hand rather than pulled from a dependency so the build stays
reproducible offline. Draws a simple shield: the icon only needs to be
recognisable in a tray and a Start-menu entry.
"""
import struct
import sys

SIZE = 32


def in_shield(x, y):
    """Return (inside, edge) for the shield silhouette."""
    cx = (SIZE - 1) / 2.0
    top, bottom = 3, 28
    if y < top or y > bottom:
        return False, False
    # Width tapers from full at the top to a point at the bottom.
    t = (y - top) / float(bottom - top)
    half = (SIZE / 2.0 - 3) * (1.0 - t ** 1.7)
    if half < 0.8:
        return False, False
    dx = abs(x - cx)
    inside = dx <= half
    edge = inside and (dx > half - 1.4 or y <= top + 1 or y >= bottom - 1)
    return inside, edge


def build_pixels():
    bg = (0, 0, 0, 0)          # transparent
    body = (37, 99, 235, 255)  # blue
    edge = (191, 219, 254, 255)  # light blue
    check = (255, 255, 255, 255)

    rows = []
    for y in range(SIZE):
        row = []
        for x in range(SIZE):
            inside, is_edge = in_shield(x, y)
            if not inside:
                row.append(bg)
            elif is_edge:
                row.append(edge)
            else:
                row.append(body)
        rows.append(row)

    # A check mark through the middle, drawn with two thick strokes.
    for y in range(SIZE):
        for x in range(SIZE):
            inside, _ = in_shield(x, y)
            if not inside:
                continue
            # Down-stroke: from (11,16) to (15,21)
            if 11 <= x <= 21 and 10 <= y <= 23:
                on_down = abs((y - 16) - 1.0 * (x - 11)) <= 1.2 and 11 <= x <= 15
                on_up = abs((y - 21) + 1.1 * (x - 15)) <= 1.2 and 15 <= x <= 21
                if on_down or on_up:
                    rows[y][x] = check
    return rows


def main(path):
    rows = build_pixels()
    # ICO stores the XOR bitmap bottom-up.
    xor = bytearray()
    for y in range(SIZE - 1, -1, -1):
        for x in range(SIZE):
            r, g, b, a = rows[y][x]
            xor += bytes((b, g, r, a))
    # AND mask: 1 bit per pixel, rows padded to 4 bytes. All zero = opaque,
    # and the alpha channel above carries the real transparency.
    andmask = bytes(4 * SIZE)

    header = struct.pack("<IiiHHIIiiII", 40, SIZE, SIZE * 2, 1, 32, 0,
                         len(xor), 0, 0, 0, 0)
    image = header + bytes(xor) + andmask

    icondir = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", SIZE, SIZE, 0, 0, 1, 32,
                        len(image), len(icondir) + 16)
    with open(path, "wb") as f:
        f.write(icondir + entry + image)
    print("wrote %s (%d bytes)" % (path, len(icondir) + 16 + len(image)))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "avsuite.ico")
