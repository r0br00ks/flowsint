"""Tests for deploy/patch_analysis_distinct.py."""

import ast
import importlib.util
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[3]
DEPLOY = ROOT / "deploy"
TARGET_REL = "flowsint-core/src/flowsint_core/core/repositories/analysis_repository.py"


def _load_patch():
    spec = importlib.util.spec_from_file_location(
        "patch_analysis_distinct_under_test", DEPLOY / "patch_analysis_distinct.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _copy(tmp_path: pathlib.Path) -> pathlib.Path:
    root = tmp_path / "app"
    dst = root / TARGET_REL
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text((ROOT / TARGET_REL).read_text())
    return root


def test_patch_removes_distinct_and_keeps_valid_python(tmp_path) -> None:
    patch = _load_patch()
    root = _copy(tmp_path)
    patch.patch(root)

    text = (root / TARGET_REL).read_text()
    assert ".distinct()" not in text
    assert ".filter(Analysis.investigation_id.in_(inv_ids))" in text
    ast.parse(text)


def test_drifted_anchor_exits_nonzero(tmp_path) -> None:
    patch = _load_patch()
    root = _copy(tmp_path)
    target = root / TARGET_REL
    target.write_text(target.read_text().replace("inv_ids", "other_ids"))

    with pytest.raises(SystemExit, match="review this patch"):
        patch.patch(root)


def test_second_apply_is_refused(tmp_path) -> None:
    patch = _load_patch()
    root = _copy(tmp_path)
    patch.patch(root)

    with pytest.raises(SystemExit, match="already patched"):
        patch.patch(root)


def test_no_bare_asserts() -> None:
    tree = ast.parse((DEPLOY / "patch_analysis_distinct.py").read_text())
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))
