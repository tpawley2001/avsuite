#!/usr/bin/env python3
"""Generate the AVSuite icons as multi-size 32-bit ICO files.

Written by hand rather than pulled from a dependency so the build stays
reproducible offline. Draws a shield with a status glyph, supersampled for
anti-aliased edges:

    ok       blue shield, check mark   (protected)
    paused   grey shield, pause bars   (real-time protection paused or off)
    warn     amber shield, exclamation (something needs attention)
    alert    red shield, cross         (a threat was found)

Usage:
    make_icon.py <out.ico>            the application icon (ok, up to 256 px)
    make_icon.py --tray <dir>         tray-<state>.ico for every state
"""
import os
import struct
import sys
import zlib

STATES = {
    #         body               edge
    "ok":     ((37, 99, 235),    (147, 197, 253)),
    "paused": ((100, 116, 139),  (203, 213, 225)),
    "warn":   ((217, 119, 6),    (253, 211, 77)),
    "alert":  ((220, 38, 38),    (252, 165, 165)),
}
WHITE = (255, 255, 255)
SS = 4  # supersamples per axis


def shield(u, v):
    """Classify a point in unit coordinates: 0 outside, 1 rim, 2 body."""
    top, bottom = 0.09, 0.93
    if v < top or v > bottom:
        return 0
    t = (v - top) / (bottom - top)
    half = 0.41 * (1.0 - t ** 1.9) ** 0.85 if t < 1 else 0
    # Shoulders: round the top corners slightly.
    if t < 0.08:
        half *= 0.93 + 0.07 * (t / 0.08)
    dx = abs(u - 0.5)
    if dx > half:
        return 0
    rim = 0.055
    if dx > half - rim or v < top + rim * 0.8:
        return 1
    return 2


def seg_dist(px, py, ax, ay, bx, by):
    vx, vy = bx - ax, by - ay
    wx, wy = px - ax, py - ay
    L = vx * vx + vy * vy
    t = max(0.0, min(1.0, (wx * vx + wy * vy) / L)) if L else 0.0
    cx, cy = ax + t * vx, ay + t * vy
    return ((px - cx) ** 2 + (py - cy) ** 2) ** 0.5


def glyph(state, u, v):
    """True when (u, v) is on the white status glyph."""
    w = 0.062
    if state == "ok":
        return (seg_dist(u, v, 0.31, 0.50, 0.45, 0.65) < w or
                seg_dist(u, v, 0.45, 0.65, 0.70, 0.36) < w)
    if state == "paused":
        return ((0.35 < u < 0.45 or 0.55 < u < 0.65) and 0.32 < v < 0.68)
    if state == "warn":
        return (seg_dist(u, v, 0.5, 0.28, 0.5, 0.56) < w or
                ((u - 0.5) ** 2 + (v - 0.70) ** 2) ** 0.5 < w * 1.15)
    if state == "alert":
        return (seg_dist(u, v, 0.36, 0.33, 0.64, 0.64) < w or
                seg_dist(u, v, 0.64, 0.33, 0.36, 0.64) < w)
    return False


def render(state, size):
    body, edge = STATES[state]
    rows = []
    for y in range(size):
        row = []
        for x in range(size):
            acc = [0.0, 0.0, 0.0, 0.0]
            for sy in range(SS):
                for sx in range(SS):
                    u = (x + (sx + 0.5) / SS) / size
                    v = (y + (sy + 0.5) / SS) / size
                    c = shield(u, v)
                    if c == 0:
                        continue
                    col = edge if c == 1 else body
                    if c == 2 and glyph(state, u, v):
                        col = WHITE
                    acc[0] += col[0]
                    acc[1] += col[1]
                    acc[2] += col[2]
                    acc[3] += 1
            n = SS * SS
            if acc[3] == 0:
                row.append((0, 0, 0, 0))
            else:
                k = acc[3]
                row.append((int(acc[0] / k), int(acc[1] / k), int(acc[2] / k),
                            int(255 * k / n)))
        rows.append(row)
    return rows


def bmp_image(rows):
    size = len(rows)
    xor = bytearray()
    for y in range(size - 1, -1, -1):  # bottom-up
        for r, g, b, a in rows[y]:
            xor += bytes((b, g, r, a))
    stride = ((size + 31) // 32) * 4
    andmask = bytes(stride * size)  # alpha carries transparency
    header = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0,
                         len(xor) + len(andmask), 0, 0, 0, 0)
    return header + bytes(xor) + andmask


def png_image(rows):
    size = len(rows)
    raw = b"".join(b"\x00" + bytes(c for px in row for c in px) for row in rows)

    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data +
                struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    return (b"\x89PNG\r\n\x1a\n" +
            chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)) +
            chunk(b"IDAT", zlib.compress(raw, 9)) +
            chunk(b"IEND", b""))


def write_ico(path, state, sizes):
    images = []
    for s in sizes:
        rows = render(state, s)
        # Vista+ reads PNG entries; using PNG for the 256 px image keeps the
        # file small.
        images.append((s, png_image(rows) if s >= 256 else bmp_image(rows)))
    out = bytearray(struct.pack("<HHH", 0, 1, len(images)))
    offset = 6 + 16 * len(images)
    for s, data in images:
        dim = 0 if s >= 256 else s
        out += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    for _, data in images:
        out += data
    with open(path, "wb") as f:
        f.write(out)
    print("wrote %s (%d bytes, %s)" % (path, len(out), "/".join(map(str, sizes))))


def main(argv):
    if len(argv) >= 2 and argv[0] == "--tray":
        os.makedirs(argv[1], exist_ok=True)
        for state in STATES:
            write_ico(os.path.join(argv[1], "tray-%s.ico" % state), state,
                      [16, 20, 24, 32, 40, 48])
        return
    path = argv[0] if argv else "avsuite.ico"
    write_ico(path, "ok", [16, 20, 24, 32, 40, 48, 64, 256])


if __name__ == "__main__":
    main(sys.argv[1:])
