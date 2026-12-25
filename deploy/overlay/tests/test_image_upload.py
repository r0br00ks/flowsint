"""Tests for authenticated photo upload API and Redis flowsint://image/ loader."""

import asyncio
import importlib.util
import io
import pathlib
import sys
import types
from typing import Dict
from unittest.mock import MagicMock

from PIL import Image as PilImage

from flowsint_enrichers.image import to_exif
from flowsint_types.image import Image

ROOT = pathlib.Path(__file__).resolve().parents[3]


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_patch_image_upload_applies_after_tool_requests(tmp_path: pathlib.Path) -> None:
    target = tmp_path / "flowsint-api/app/main.py"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((ROOT / "flowsint-api/app/main.py").read_text())

    _load("patch_tool_requests", ROOT / "deploy/patch_tool_requests.py").patch(tmp_path)
    _load("patch_image_upload", ROOT / "deploy/patch_image_upload.py").patch(tmp_path)
    patched = target.read_text()
    assert "image_upload_router" in patched
    assert 'prefix="/api/images"' in patched


def test_upload_and_load_image_bytes_roundtrip(monkeypatch) -> None:
    fake_app = types.ModuleType("app")
    fake_api = types.ModuleType("app.api")
    fake_deps = types.ModuleType("app.api.deps")
    fake_deps.get_current_user = lambda: None
    fake_models = types.ModuleType("flowsint_core.core.models")
    fake_models.Profile = object

    monkeypatch.setitem(sys.modules, "app", fake_app)
    monkeypatch.setitem(sys.modules, "app.api", fake_api)
    monkeypatch.setitem(sys.modules, "app.api.deps", fake_deps)
    monkeypatch.setitem(sys.modules, "flowsint_core.core.models", fake_models)

    store: Dict[str, bytes] = {}

    class FakeRedis:
        def setex(self, k: str, _ttl: int, v: bytes) -> None:
            store[k] = v

        def get(self, k: str):
            return store.get(k)

    iu = _load("image_upload", ROOT / "deploy/overlay/api/image_upload.py")
    monkeypatch.setattr(iu, "_redis_raw", lambda: FakeRedis())

    # Build a synthetic JPEG
    img = PilImage.new("RGB", (32, 24), color=(10, 20, 30))
    buf = io.BytesIO()
    img.save(buf, format="JPEG")
    raw_bytes = buf.getvalue()

    class FakeUpload:
        filename = "missing-person-clue.jpg"
        content_type = "image/jpeg"

        async def read(self) -> bytes:
            return raw_bytes

    user = types.SimpleNamespace(email="ronald@example.com", id="u1")
    res = asyncio.run(iu.upload_image(file=FakeUpload(), current_user=user))
    assert res["url"].startswith("flowsint://image/")
    assert res["width"] == 32
    assert res["height"] == 24

    # Verify load_image_bytes reads directly from Redis and image_to_exif parses it
    fake_redis_mod = types.ModuleType("redis")
    fake_redis_mod.from_url = lambda *_a, **_kw: FakeRedis()
    monkeypatch.setitem(sys.modules, "redis", fake_redis_mod)

    loaded_bytes, mime = asyncio.run(to_exif.load_image_bytes(res["url"]))
    assert loaded_bytes == raw_bytes
    assert mime == "image/jpeg"

    enr = to_exif.ImageToExif(sketch_id="s1", scan_id="c1", graph_service=MagicMock())
    parsed = asyncio.run(enr.fetch(Image(url=res["url"])))
    assert parsed["width"] == 32
    assert parsed["height"] == 24
