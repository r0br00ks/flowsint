"""Tests for deploy/patch_scan_stop.py and MachineEnricher stop flag."""

import ast
import asyncio
import importlib.util
import pathlib
from unittest.mock import MagicMock

import pytest

from flowsint_enrichers import machine_base as mb
from flowsint_types.domain import Domain

ROOT = pathlib.Path(__file__).resolve().parents[3]
DEPLOY = ROOT / "deploy"
TARGET_REL = "flowsint-api/app/api/routes/scan.py"


def _load_patch():
    spec = importlib.util.spec_from_file_location("patch_scan_stop_under_test", DEPLOY / "patch_scan_stop.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _copy(tmp_path: pathlib.Path) -> pathlib.Path:
    root = tmp_path / "app"
    dst = root / TARGET_REL
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text((ROOT / TARGET_REL).read_text())
    return root


def test_patch_adds_stop_route_and_keeps_valid_python(tmp_path) -> None:
    patch = _load_patch()
    root = _copy(tmp_path)
    patch.patch(root)
    text = (root / TARGET_REL).read_text()
    assert '@router.post("/sketch/{id}/stop")' in text
    assert "def stop_sketch_scans(" in text
    ast.parse(text)


def test_second_apply_and_drift_fail_loudly(tmp_path) -> None:
    patch = _load_patch()
    root = _copy(tmp_path)
    patch.patch(root)
    with pytest.raises(SystemExit, match="already patched"):
        patch.patch(root)

    root2 = tmp_path / "app2"
    dst2 = root2 / TARGET_REL
    dst2.parent.mkdir(parents=True, exist_ok=True)
    dst2.write_text("changed")
    with pytest.raises(SystemExit, match="review this patch"):
        patch.patch(root2)


def test_no_bare_asserts() -> None:
    tree = ast.parse((DEPLOY / "patch_scan_stop.py").read_text())
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))


def test_machine_halts_when_stop_requested(monkeypatch) -> None:
    ran = []

    class FakeSub:
        OutputType = Domain

        async def execute(self, data):
            ran.append(data[0]["domain"])
            return [Domain(domain="sub.acme.org")]

    class FakeReg:
        def get_enricher(self, *a, **kw):
            return FakeSub()

    monkeypatch.setattr(mb, "ENRICHER_REGISTRY", FakeReg())

    class M(mb.MachineEnricher):
        ROOT_STEPS = ["step1"]
        RULES = {"Domain": ["step2"]}

        @classmethod
        def name(cls):
            return "m_stop"

        @classmethod
        def category(cls):
            return "Domain"

        @classmethod
        def key(cls):
            return "domain"

    m = M(sketch_id="s1", scan_id="c1", graph_service=MagicMock(), params={"max_depth": "3", "skip_cdn_ips": "no"})
    monkeypatch.setattr(m, "_stop_requested", lambda _ts: True)
    stats = asyncio.run(m.run_machine(Domain(domain="acme.org")))
    assert stats["stopped"] is True
    assert stats["steps"] == 0
    assert ran == []
