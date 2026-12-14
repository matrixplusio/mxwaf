#!/usr/bin/env python3
"""Rasterise Natural Earth land onto a hexagonal dot grid for the light wall screen.

Usage (standard library only; -I keeps the data directory off the import path):

    python3 -I ui/scripts/gen-world-dots.py <ne_110m_admin_0_countries.geojson> <sha256> \
        > ui/src/pages/screen/world-dots.ts

The source is Natural Earth 1:110m Admin 0 Countries, public domain
(https://www.naturalearthdata.com/about/terms-of-use/). Only the derived dot grid and a
few approximate country centres are committed; the GeoJSON itself is not.
"""

import hashlib
import json
import math
import sys

SOURCE_URL = "https://raw.githubusercontent.com/nvkelso/natural-earth-vector/v5.1.2/geojson/ne_110m_admin_0_countries.geojson"
VERSION = "v5.1.2"

# Mercator between 75N and 56S: the far Arctic and Antarctica are cut, they would take
# a third of the wall for no traffic, and Mercator makes the land taller so the map can
# fill a wall panel. The hex grid is even in projected space, so dots stay round.
LON_MIN, LAT_MAX, LAT_MIN = -180.0, 75.0, -56.0
COLS = 250
STEP = 2 * math.pi / COLS  # projected units (radians of longitude) between dots in a row
ROW = STEP * math.sqrt(3) / 2  # hex rows: odd rows shift half a step


def merc(lat):
    return math.log(math.tan(math.pi / 4 + math.radians(lat) / 2))


def unmerc(y):
    return math.degrees(2 * math.atan(math.exp(y)) - math.pi / 2)


Y_MAX, Y_MIN = merc(LAT_MAX), merc(LAT_MIN)

# Countries the sample attack sources use. Computed from the largest polygon so an
# overseas territory does not drag the centre into the sea.
SAMPLE_COUNTRIES = ["CN", "US", "NL", "DE", "RO", "GB", "JP", "BR", "IN", "RU", "KR", "FR", "CA", "AU", "VN", "ZA"]
# Too small for the 1:110m set; hand-placed approximate centres.
MANUAL = {"SG": (103.8, 1.35)}


def rings_of(geom):
    if geom["type"] == "Polygon":
        return [geom["coordinates"]]
    if geom["type"] == "MultiPolygon":
        return geom["coordinates"]
    raise ValueError("unexpected geometry " + geom["type"])


def inside(x, y, ring):
    hit = False
    n = len(ring)
    j = n - 1
    for i in range(n):
        xi, yi = ring[i][0], ring[i][1]
        xj, yj = ring[j][0], ring[j][1]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi) + xi:
            hit = not hit
        j = i
    return hit


def area_centroid(ring):
    a = cx = cy = 0.0
    for i in range(len(ring) - 1):
        x0, y0 = ring[i][0], ring[i][1]
        x1, y1 = ring[i + 1][0], ring[i + 1][1]
        f = x0 * y1 - x1 * y0
        a += f
        cx += (x0 + x1) * f
        cy += (y0 + y1) * f
    a /= 2
    if a == 0:
        return 0.0, None
    return abs(a), (cx / (6 * a), cy / (6 * a))


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: gen-world-dots.py <geojson> <sha256>")
    path, sha = sys.argv[1], sys.argv[2].lower()
    # The header states the source's hash, so it must be the file actually read,
    # not whatever was typed (which would also land verbatim in the TS output).
    with open(path, "rb") as f:
        actual = hashlib.sha256(f.read()).hexdigest()
    if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha) or sha != actual:
        sys.exit("sha256 does not match the file: got " + actual)
    with open(path, encoding="utf-8") as f:
        data = json.load(f)

    polys = []  # (bbox, [outer, holes...])
    centres = {}
    for feat in data["features"]:
        props = feat["properties"]
        code = props.get("ISO_A2_EH") or props.get("ISO_A2")
        best = (0.0, None)
        for poly in rings_of(feat["geometry"]):
            outer = poly[0]
            xs = [p[0] for p in outer]
            ys = [p[1] for p in outer]
            polys.append(((min(xs), min(ys), max(xs), max(ys)), poly))
            area, c = area_centroid(outer)
            if c and area > best[0]:
                best = (area, c)
        if code in SAMPLE_COUNTRIES and best[1]:
            centres[code] = (round(best[1][0], 1), round(best[1][1], 1))
    for code, c in MANUAL.items():
        centres.setdefault(code, c)
    missing = [c for c in SAMPLE_COUNTRIES if c not in centres]
    if missing:
        sys.exit("no centre for " + ",".join(missing))

    cols = COLS
    rows = int(math.floor((Y_MAX - Y_MIN) / ROW)) + 1
    runs = []
    dots = 0
    for r in range(rows):
        lat = unmerc(Y_MAX - r * ROW)
        shift = math.degrees(STEP) / 2 if r % 2 else 0.0
        line = []
        start = None
        for c in range(cols + 1):
            land = False
            if c < cols:
                lon = LON_MIN + math.degrees(STEP) * (c + 0.5) + shift
                if lon > 180:
                    lon -= 360
                for (x0, y0, x1, y1), poly in polys:
                    if x0 <= lon <= x1 and y0 <= lat <= y1 and inside(lon, lat, poly[0]):
                        if not any(inside(lon, lat, h) for h in poly[1:]):
                            land = True
                            break
            if land and start is None:
                start = c
            elif not land and start is not None:
                line += [start, c - start]
                dots += c - start
                start = None
        runs.append(line)

    out = sys.stdout
    out.write("// Generated by ui/scripts/gen-world-dots.py; do not edit by hand.\n")
    out.write("// Source: Natural Earth 1:110m Cultural Vectors, Admin 0 - Countries, " + VERSION + "\n")
    out.write("// URL: " + SOURCE_URL + "\n")
    out.write("// SHA-256 of the source file: " + sha + "\n")
    out.write("// Licence: public domain (https://www.naturalearthdata.com/about/terms-of-use/).\n")
    out.write("// Land on a hex grid in Mercator, 75N to 56S, " + str(cols) + " columns by " + str(rows) + " rows, " + str(dots) + " dots.\n")
    out.write("// Each row lists [startCol, length] pairs; odd rows are shifted half a step to the east.\n")
    out.write("// yMax/yMin are the Mercator y of the top and bottom edges; row is the row pitch in the same units.\n\n")
    meta = {"lonMin": LON_MIN, "latMax": LAT_MAX, "latMin": LAT_MIN, "yMax": round(Y_MAX, 6), "yMin": round(Y_MIN, 6), "row": round(ROW, 6), "cols": cols, "rows": rows}
    out.write("export const GRID = " + json.dumps(meta, separators=(", ", ": ")) + " as const;\n\n")
    out.write("export const RUNS: readonly (readonly number[])[] = [\n")
    for line in runs:
        out.write("  [" + ",".join(str(v) for v in line) + "],\n")
    out.write("];\n\n")
    out.write("// Approximate centres [lon, lat] for placing sample sources; never a client's location.\n")
    out.write("export const CENTRES: Readonly<Record<string, readonly [number, number]>> = {\n")
    for code in sorted(centres):
        lon, lat = centres[code]
        out.write("  " + code + ": [" + str(lon) + ", " + str(lat) + "],\n")
    out.write("};\n")


if __name__ == "__main__":
    main()
