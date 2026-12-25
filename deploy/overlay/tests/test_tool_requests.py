"""Tests for Phase 3 tool_requests API and patch_tool_requests."""

import importlib.util
import pathlib
import sys
import types
from typing import Any, Dict, List


ROOT = pathlib.Path(__file__).resolve().parents[3]


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_patch_tool_requests_applies_cleanly(tmp_path: pathlib.Path) -> None:
    target = tmp_path / "flowsint-api/app/main.py"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((ROOT / "flowsint-api/app/main.py").read_text())

    mod = _load_module("patch_tool_requests", ROOT / "deploy/patch_tool_requests.py")
    mod.patch(tmp_path)
    patched = target.read_text()
    assert "tool_requests_router" in patched
    assert 'prefix="/api/tool-requests"' in patched


def test_tool_requests_catalog_and_brief(monkeypatch) -> None:
    # Stub app.api.deps and flowsint_core.core.models so module loads cleanly in unit tests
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

    tr = _load_module("tool_requests", ROOT / "deploy/overlay/api/tool_requests.py")

    recs = tr.lookup_gap_recommendations("CryptoWallet", "crypto_attr")
    assert any("kali-arsenal" in m["tool"] for m in recs["arsenal_matches"])
    assert any("OFAC" in s["name"] for s in recs["suggested_sources"])

    recs_finding = tr.lookup_gap_recommendations("Finding", "finding_exploit")
    assert any("searchsploit" in m["tool"] for m in recs_finding["arsenal_matches"])

    # Fake Redis list to verify create + list round-trip
    stored: List[str] = []

    class FakeRedis:
        def lpush(self, _k: str, v: str) -> None:
            stored.insert(0, v)

        def ltrim(self, _k: str, start: int, end: int) -> None:
            del stored[end + 1 :]

        def lrange(self, _k: str, start: int, end: int) -> List[str]:
            return stored[start : end + 1]

    monkeypatch.setattr(tr, "_redis_client", lambda: FakeRedis())
    user = types.SimpleNamespace(email="ronald@example.com", id="u1")
    payload = tr.ToolRequestCreate(
        node_type="CryptoWallet",
        node_label="bc1qexample",
        vector_id="crypto_attr",
        vector_label="Attribution & Sanctions",
        vector_code="INTEL",
    )
    created: Dict[str, Any] = tr.create_tool_request(payload, current_user=user)
    assert created["request_id"].startswith("REQ-")
    assert created["queued_in_redis"] is True
    assert "kali-arsenal" in created["agent_brief"]

    listed = tr.list_tool_requests(limit=10, current_user=user)
    assert listed["count"] == 1
    assert listed["requests"][0]["request_id"] == created["request_id"]
