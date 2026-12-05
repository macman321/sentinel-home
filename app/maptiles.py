"""Dark street-map tiles for the Connections globe (map_tiles.enabled; off by default).

Esri's Dark Gray Canvas ships as two layers (base + labels) and globe.gl's tile engine takes a single image per
tile. So the server fetches both, draws the labels over the base, and serves one JPEG. Tiles are cached in
map_tiles.cache_dir (default <data>/tiles) and in memory. No tiles are shipped with the project.

Using this fetches tiles from Esri's public service: check that your use fits Esri's terms of use, or point
ESRI at a tile source you are entitled to use. With the integration off the globe uses the bundled Earth image.

Real tiles exist down to zoom 16 everywhere; deeper requests are clamped by the page (maxLevel 16).
"""
from __future__ import annotations

import io
import os
import threading
import urllib.request
from collections import OrderedDict

from PIL import Image

from sentinel_home import config

ESRI = "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas"
MAX_Z = 16
CACHE_DIR = str(config.get()["map_tiles"]["cache_dir"] or (config.data_dir() / "tiles" / "esri-dark"))
_mem: "OrderedDict[str, bytes]" = OrderedDict()
_lock = threading.Lock()
UA = {"User-Agent": "sentinel-home/0.1 (self-hosted home dashboard)"}


def _fetch(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=10) as r:
        return r.read()


def _disk_path(z: int, x: int, y: int):
    if not CACHE_DIR:
        return None
    return os.path.join(CACHE_DIR, str(z), str(x), "%d.jpg" % y)


def tile(z: int, x: int, y: int) -> bytes:
    if not (0 <= z <= MAX_Z and 0 <= x < 2 ** z and 0 <= y < 2 ** z):
        raise ValueError("tile out of range")
    key = "%d/%d/%d" % (z, x, y)
    with _lock:
        if key in _mem:
            _mem.move_to_end(key)
            return _mem[key]
    p = _disk_path(z, x, y)
    if p and os.path.exists(p):
        with open(p, "rb") as f:
            data = f.read()
    else:
        base = Image.open(io.BytesIO(_fetch("%s/World_Dark_Gray_Base/MapServer/tile/%d/%d/%d" % (ESRI, z, y, x)))).convert("RGB")
        try:
            ref = Image.open(io.BytesIO(_fetch("%s/World_Dark_Gray_Reference/MapServer/tile/%d/%d/%d" % (ESRI, z, y, x)))).convert("RGBA")
            if ref.size != base.size:
                ref = ref.resize(base.size)
            base.paste(ref, (0, 0), ref)
        except Exception:
            pass  # labels are optional; a base tile alone is still a map
        out = io.BytesIO()
        base.save(out, "JPEG", quality=85, optimize=True)
        data = out.getvalue()
        if p:
            try:
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p + ".tmp", "wb") as f:
                    f.write(data)
                os.replace(p + ".tmp", p)
            except OSError:
                pass
    with _lock:
        _mem[key] = data
        while len(_mem) > 2000:
            _mem.popitem(last=False)
    return data
