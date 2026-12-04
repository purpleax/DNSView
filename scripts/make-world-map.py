#!/usr/bin/env python3
"""Make engine/static/world.svg from Natural Earth's 1:110m land outline.

The map is embedded in dnsview so the regional propagation view never
fetches map tiles. Natural Earth data is in the public domain.

Usage:
    python3 -I scripts/make-world-map.py path/to/ne_110m_land.zip engine/static/world.svg

Get ne_110m_land.zip from https://www.naturalearthdata.com/downloads/110m-physical-vectors/
("Land"). This script only reads the file given; it downloads nothing.

The SVG uses a plain equirectangular projection, 1000 units wide for 360
degrees of longitude, so a point is placed with:
    x = (lon + 180) / 360 * 1000
    y = (TOP - lat) / 360 * 1000
Antarctica is cut off below 60 degrees south to save height. TOP and the
height are written into the file as data-top and the viewBox, and
index.html reads them from there.
"""
import struct
import sys
import zipfile

WIDTH = 1000.0
TOP = 84.0      # northernmost latitude drawn
BOTTOM = -58.0  # southernmost latitude drawn


def read_shp(data):
    """Yield the rings (lists of lon/lat pairs) of every polygon in a .shp file."""
    if struct.unpack(">i", data[0:4])[0] != 9994:
        raise SystemExit("not a shapefile")
    pos = 100
    while pos + 8 <= len(data):
        _, words = struct.unpack(">ii", data[pos:pos + 8])
        pos += 8
        rec = data[pos:pos + words * 2]
        pos += words * 2
        if len(rec) < 44:
            continue
        shape = struct.unpack("<i", rec[0:4])[0]
        if shape != 5:  # polygon
            continue
        parts, points = struct.unpack("<ii", rec[36:44])
        starts = list(struct.unpack("<%di" % parts, rec[44:44 + 4 * parts])) + [points]
        base = 44 + 4 * parts
        for i in range(parts):
            ring = []
            for j in range(starts[i], starts[i + 1]):
                lon, lat = struct.unpack("<dd", rec[base + 16 * j:base + 16 * j + 16])
                ring.append((lon, lat))
            yield ring


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    src, dst = sys.argv[1], sys.argv[2]
    if src.endswith(".zip"):
        with zipfile.ZipFile(src) as z:
            name = next(n for n in z.namelist() if n.endswith(".shp"))
            data = z.read(name)
    else:
        with open(src, "rb") as f:
            data = f.read()

    scale = WIDTH / 360.0
    height = (TOP - BOTTOM) * scale
    paths = []
    for ring in read_shp(data):
        if max(lat for _, lat in ring) < BOTTOM:
            continue  # Antarctica
        out = []
        last = None
        for lon, lat in ring:
            lat = max(BOTTOM, min(TOP, lat))
            p = ("%.1f" % ((lon + 180.0) * scale), "%.1f" % ((TOP - lat) * scale))
            if p != last:
                out.append(p)
                last = p
        if len(out) < 3:
            continue
        paths.append("M" + "L".join(x.rstrip("0").rstrip(".") + " " + y.rstrip("0").rstrip(".") for x, y in out) + "Z")

    svg = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<!-- Land outline from Natural Earth 1:110m (public domain, naturalearthdata.com). "
        "Made by scripts/make-world-map.py; do not edit by hand. -->\n"
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" data-top="%g" data-scale="%.6f">\n'
        '<path id="land" d="%s"/>\n</svg>\n'
    ) % (WIDTH, round(height), TOP, scale, "".join(paths))
    with open(dst, "w", encoding="utf-8") as f:
        f.write(svg)
    print("%s: %d rings, %d bytes, viewBox 0 0 %d %d" % (dst, len(paths), len(svg), WIDTH, round(height)))


if __name__ == "__main__":
    main()
