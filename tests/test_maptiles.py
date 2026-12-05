"""Dark map tiles: Esri base + labels composited server-side (CARTO now demands an API key)."""
import io
import os
import sys

import pytest
from PIL import Image

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app"))
import maptiles  # noqa: E402


def _png(color, mode="RGB"):
    b = io.BytesIO()
    Image.new(mode, (256, 256), color).save(b, "PNG")
    return b.getvalue()


def test_composites_labels_over_base_and_caches(monkeypatch, tmp_path):
    calls = []

    def fake_fetch(url):
        calls.append(url)
        if "Reference" in url:
            im = Image.new("RGBA", (256, 256), (0, 0, 0, 0))
            im.putpixel((10, 10), (255, 255, 255, 255))  # one opaque "label" pixel
            b = io.BytesIO(); im.save(b, "PNG"); return b.getvalue()
        return _png((40, 40, 40))
    monkeypatch.setattr(maptiles, "_fetch", fake_fetch)
    monkeypatch.setattr(maptiles, "CACHE_DIR", str(tmp_path / "tiles"))
    maptiles._mem.clear()
    data = maptiles.tile(5, 8, 12)
    im = Image.open(io.BytesIO(data))
    assert im.format == "JPEG" and im.size == (256, 256)
    assert im.getpixel((10, 10))[0] > 200 and im.getpixel((100, 100))[0] < 60
    assert any("World_Dark_Gray_Base/MapServer/tile/5/12/8" in u for u in calls)  # Esri order is z/y/x
    n = len(calls)
    maptiles.tile(5, 8, 12)
    assert len(calls) == n  # served from memory


def test_labels_optional_and_bounds(monkeypatch, tmp_path):
    def fake_fetch(url):
        if "Reference" in url:
            raise OSError("labels down")
        return _png((40, 40, 40))
    monkeypatch.setattr(maptiles, "_fetch", fake_fetch)
    monkeypatch.setattr(maptiles, "CACHE_DIR", str(tmp_path / "tiles"))
    maptiles._mem.clear()
    assert Image.open(io.BytesIO(maptiles.tile(3, 1, 1))).size == (256, 256)
    for bad in ((17, 0, 0), (3, 8, 0), (3, 0, -1)):
        with pytest.raises(ValueError):
            maptiles.tile(*bad)
