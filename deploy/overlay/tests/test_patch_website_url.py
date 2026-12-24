"""Tests for deploy/patch_website_url.py."""

import ast
import importlib.util
import pathlib
import sys
import types

import pytest
from pydantic import ValidationError

ROOT = pathlib.Path(__file__).resolve().parents[3]
DEPLOY = ROOT / "deploy"
TARGET_REL = "flowsint-types/src/flowsint_types/website.py"


def _load_patch():
    spec = importlib.util.spec_from_file_location("patch_website_url_under_test", DEPLOY / "patch_website_url.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _copy(tmp_path: pathlib.Path) -> pathlib.Path:
    root = tmp_path / "app"
    dst = root / TARGET_REL
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text((ROOT / TARGET_REL).read_text())
    return root


def _load_patched_website_class(patched_file: pathlib.Path):
    """Import the patched website.py in isolation against the real flowsint_types package."""
    pkg = types.ModuleType("_patched_flowsint_types")
    pkg.__path__ = [str(ROOT / "flowsint-types/src/flowsint_types")]
    sys.modules["_patched_flowsint_types"] = pkg
    try:
        from flowsint_types import domain, flowsint_base, registry

        sys.modules["_patched_flowsint_types.domain"] = domain
        sys.modules["_patched_flowsint_types.flowsint_base"] = flowsint_base
        sys.modules["_patched_flowsint_types.registry"] = registry
        spec = importlib.util.spec_from_file_location("_patched_flowsint_types.website", patched_file)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.Website
    finally:
        for k in list(sys.modules):
            if k == "_patched_flowsint_types" or k.startswith("_patched_flowsint_types."):
                sys.modules.pop(k, None)


def test_patch_accepts_bare_domains_and_preserves_scheme_checks(tmp_path) -> None:
    patch = _load_patch()
    root = _copy(tmp_path)
    patch.patch(root)

    Website = _load_patched_website_class(root / TARGET_REL)

    assert str(Website(url="Trupanion.com").url) == "https://trupanion.com/"
    assert str(Website(url="  www.trupanion.com/plans?a=1  ").url) == "https://www.trupanion.com/plans?a=1"
    assert str(Website(url="example.com:8443/test").url) == "https://example.com:8443/test"
    assert str(Website(url="http://example.com").url) == "http://example.com/"
    assert str(Website.from_string("trupanion.com").url) == "https://trupanion.com/"

    for bad in ("", "   ", "javascript:alert(1)", "mailto:a@b.com", "ftp://example.com"):
        with pytest.raises(ValidationError):
            Website(url=bad)


def test_drifted_anchor_exits_nonzero(tmp_path) -> None:
    patch = _load_patch()
    root = _copy(tmp_path)
    target = root / TARGET_REL
    target.write_text(target.read_text().replace("HttpUrl", "AnyUrl"))

    with pytest.raises(SystemExit, match="review this patch"):
        patch.patch(root)


def test_second_apply_is_refused(tmp_path) -> None:
    patch = _load_patch()
    root = _copy(tmp_path)
    patch.patch(root)

    with pytest.raises(SystemExit, match="already patched"):
        patch.patch(root)


def test_no_bare_asserts() -> None:
    tree = ast.parse((DEPLOY / "patch_website_url.py").read_text())
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))
