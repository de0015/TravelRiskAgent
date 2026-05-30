"""
map_utils.py — Generates a static country map PNG using free OSM tiles,
with the country border highlighted in red.

No API key required. Uses:
  - OpenStreetMap Nominatim for geocoding + border polygon
  - OpenStreetMap tile server for the base map
  - Pillow to composite tiles and draw the border
"""

import io
import math
import tempfile
from typing import Optional

import requests
from PIL import Image, ImageDraw

NOMINATIM_URL = "https://nominatim.openstreetmap.org/search"
OSM_TILE_URL  = "https://tile.openstreetmap.org/{z}/{x}/{y}.png"
TILE_SIZE     = 256

_HEADERS = {
    "User-Agent": "OSINTThreatAnalyst/1.0 (HuggingFace Space; non-commercial research)"
}


# ---------------------------------------------------------------------------
# Tile / coordinate math
# ---------------------------------------------------------------------------

def _deg2tile(lat: float, lon: float, zoom: int) -> tuple:
    lat_r = math.radians(lat)
    n = 2 ** zoom
    x = int((lon + 180.0) / 360.0 * n)
    y = int((1.0 - math.asinh(math.tan(lat_r)) / math.pi) / 2.0 * n)
    return x, y


def _geo_to_px(lat: float, lon: float, x_min_tile: int, y_min_tile: int, zoom: int) -> tuple:
    """Convert a lat/lon pair to pixel coordinates on the composited canvas."""
    n = 2 ** zoom
    tx = (lon + 180.0) / 360.0 * n
    lat_r = math.radians(lat)
    ty = (1.0 - math.asinh(math.tan(lat_r)) / math.pi) / 2.0 * n
    px = int((tx - x_min_tile) * TILE_SIZE)
    py = int((ty - y_min_tile) * TILE_SIZE)
    return px, py


def _zoom_for_bbox(north: float, south: float, east: float, west: float) -> int:
    span = max(abs(north - south), abs(east - west))
    if span > 60: return 3
    if span > 30: return 4
    if span > 15: return 5
    if span > 7:  return 6
    if span > 3:  return 7
    if span > 1:  return 8
    return 9


# ---------------------------------------------------------------------------
# Border drawing
# ---------------------------------------------------------------------------

def _draw_border(canvas: Image.Image, geojson: dict,
                 x_min_tile: int, y_min_tile: int, zoom: int) -> None:
    """
    Draw the country border polygon(s) on *canvas* in red.
    Handles both Polygon and MultiPolygon geometry types.
    """
    draw = ImageDraw.Draw(canvas)
    geom_type = geojson.get("type", "")
    coords    = geojson.get("coordinates", [])

    def draw_ring(ring):
        pixels = [_geo_to_px(lat, lon, x_min_tile, y_min_tile, zoom) for lon, lat in ring]
        if len(pixels) >= 2:
            # Thick red outline
            draw.line(pixels + [pixels[0]], fill=(220, 30, 30), width=3)
            # Thin white inner stroke for contrast
            draw.line(pixels + [pixels[0]], fill=(255, 255, 255), width=1)

    if geom_type == "Polygon":
        # coords[0] is the outer ring; the rest are holes — skip holes
        if coords:
            draw_ring(coords[0])

    elif geom_type == "MultiPolygon":
        # Each entry in coords is a polygon (list of rings); draw outer rings only
        for polygon in coords:
            if polygon:
                draw_ring(polygon[0])


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def generate_country_map(country: str) -> Optional[str]:
    """
    Download OSM tiles for *country*, draw its border, return path to temp PNG.
    Returns None on any failure so the PDF still exports without a map.
    """
    if not country or not country.strip():
        return None

    # 1. Geocode + fetch border polygon from Nominatim in one request
    try:
        resp = requests.get(
            NOMINATIM_URL,
            params={
                "q":               country,
                "format":          "json",
                "limit":           5,
                "polygon_geojson": 1,
            },
            headers=_HEADERS,
            timeout=15,
        )
        results = resp.json()
        if not results:
            return None

        # Prefer boundary / administrative results
        entry = None
        for r in results:
            if r.get("type") in ("administrative", "country") or r.get("class") == "boundary":
                entry = r
                break
        if entry is None:
            entry = results[0]

        bb = entry.get("boundingbox")  # [south, north, west, east]
        if not bb or len(bb) != 4:
            return None
        south, north, west, east = (float(v) for v in bb)

        geojson = entry.get("geojson")  # polygon geometry, may be None

    except Exception:
        return None

    # 2. Zoom + tile range
    zoom    = _zoom_for_bbox(north, south, east, west)
    n_total = 2 ** zoom

    x_sw, y_sw = _deg2tile(south, west, zoom)
    x_ne, y_ne = _deg2tile(north, east, zoom)

    x_min = min(x_sw, x_ne) - 1
    x_max = max(x_sw, x_ne) + 1
    y_min = min(y_sw, y_ne) - 1
    y_max = max(y_sw, y_ne) + 1

    # Clamp to at most 5×4 tiles to keep the image compact
    if x_max - x_min > 4:
        cx = (x_min + x_max) // 2
        x_min, x_max = cx - 2, cx + 2
    if y_max - y_min > 3:
        cy = (y_min + y_max) // 2
        y_min, y_max = cy - 1, cy + 2

    cols = x_max - x_min + 1
    rows = y_max - y_min + 1

    # 3. Download and composite tiles
    canvas = Image.new("RGB", (cols * TILE_SIZE, rows * TILE_SIZE), (200, 205, 210))

    for row_idx, ty in enumerate(range(y_min, y_max + 1)):
        for col_idx, tx in enumerate(range(x_min, x_max + 1)):
            tx_w = tx % n_total
            if ty < 0 or ty >= n_total:
                continue
            try:
                url      = OSM_TILE_URL.format(z=zoom, x=tx_w, y=ty)
                r        = requests.get(url, headers=_HEADERS, timeout=8)
                tile_img = Image.open(io.BytesIO(r.content)).convert("RGB")
                canvas.paste(tile_img, (col_idx * TILE_SIZE, row_idx * TILE_SIZE))
            except Exception:
                pass

    # 4. Draw country border
    if geojson:
        try:
            _draw_border(canvas, geojson, x_min, y_min, zoom)
        except Exception:
            pass  # map still usable without border

    # 5. OSM attribution (required by tile usage policy)
    try:
        draw      = ImageDraw.Draw(canvas)
        attr_text = "© OpenStreetMap contributors"
        draw.rectangle([0, canvas.height - 16, canvas.width, canvas.height],
                       fill=(255, 255, 255))
        draw.text((4, canvas.height - 13), attr_text, fill=(80, 80, 80))
    except Exception:
        pass

    # 6. Save
    try:
        tmp = tempfile.mktemp(suffix=".png")
        canvas.save(tmp, format="PNG")
        return tmp
    except Exception:
        return None
