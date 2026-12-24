"""patch_categories.py: SystemExit guards (python -O safe) and the Breach registration."""

import importlib.util
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[3]
DEPLOY = ROOT / "deploy"
TARGET_REL = "flowsint-core/src/flowsint_core/core/services/type_registry_service.py"


def _load_patch():
    spec = importlib.util.spec_from_file_location("patch_categories_under_test", DEPLOY / "patch_categories.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _copy(tmp_path: pathlib.Path) -> pathlib.Path:
    root = tmp_path / "app"
    dst = root / TARGET_REL
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text((ROOT / TARGET_REL).read_text())
    return root


def test_patch_adds_breach_and_keeps_the_anchor(tmp_path) -> None:
    patch = _load_patch()
    root = _copy(tmp_path)

    patch.patch(root)

    text = (root / TARGET_REL).read_text()
    assert '("Breach", "name", None),' in text
    assert '("Cve", "cve_id", None),' in text
    assert '("LegalEntity", "lei", None),' in text
    # the anchor stays, exactly once, so the extra rows are inserted below the Weapon entry
    assert text.count('("Weapon", "name", "weapon"),') == 1


def test_a_drifted_anchor_exits_nonzero(tmp_path) -> None:
    patch = _load_patch()
    root = _copy(tmp_path)
    target = root / TARGET_REL
    target.write_text(target.read_text().replace('("Weapon", "name", "weapon"),', '("Weapon", "name", "changed"),', 1))

    with pytest.raises(SystemExit, match="review this patch"):
        patch.patch(root)


def test_a_second_apply_is_refused(tmp_path) -> None:
    patch = _load_patch()
    root = _copy(tmp_path)
    patch.patch(root)

    with pytest.raises(SystemExit, match="already patched"):
        patch.patch(root)


def test_no_bare_asserts_remain(tmp_path) -> None:
    import ast

    source = (DEPLOY / "patch_categories.py").read_text()
    tree = ast.parse(source)
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))  # -O would strip a bare assert
