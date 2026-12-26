"""Tests for deploy/patch_template_enricher.py (1-to-many fan-out, relationship, multi-field vars)."""

import importlib.util
import pathlib
import shutil
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
PATCH_SCRIPT = REPO_ROOT / "deploy" / "patch_template_enricher.py"


def _load_patch_module():
    spec = importlib.util.spec_from_file_location("patch_template_enricher", PATCH_SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_patch_applies_cleanly_and_fixes_fanout_relationship_and_fields(tmp_path: pathlib.Path) -> None:
    # Copy the two target files into an isolated temp root and apply the patch
    rel_types = pathlib.Path("flowsint-core/src/flowsint_core/templates/types.py")
    rel_enr = pathlib.Path("flowsint-core/src/flowsint_core/core/template_enricher.py")
    for rel in (rel_types, rel_enr):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / rel, dst)

    patch_mod = _load_patch_module()
    patch_mod.patch(tmp_path)

    # Re-applying should fail loudly with SystemExit (python -O safe)
    with pytest.raises(SystemExit):
        patch_mod.patch(tmp_path)

    # Load patched types.py and template_enricher.py via exec in isolated modules
    types_spec = importlib.util.spec_from_file_location("patched_tpl_types", tmp_path / rel_types)
    assert types_spec and types_spec.loader
    types_mod = importlib.util.module_from_spec(types_spec)
    types_spec.loader.exec_module(types_mod)

    # Verify TemplateOutput accepts optional relationship
    out_cfg = types_mod.TemplateOutput(type="Domain", is_array=True, relationship="HAS_SUBDOMAIN")
    assert out_cfg.relationship == "HAS_SUBDOMAIN"

    # Load patched template_enricher.py
    enr_spec = importlib.util.spec_from_file_location("patched_tpl_enricher", tmp_path / rel_enr)
    assert enr_spec and enr_spec.loader
    enr_mod = importlib.util.module_from_spec(enr_spec)
    enr_spec.loader.exec_module(enr_mod)

    from flowsint_types.domain import Domain
    from flowsint_types.individual import Individual

    # 1. Verify _build_template_values exposes all scalar fields (e.g. first_name, last_name)
    tpl_person = SimpleNamespace(
        name="person-api",
        category="Individual",
        input=SimpleNamespace(type="Individual", key="full_name"),
        output=types_mod.TemplateOutput(type="Domain", is_array=True),
        request=SimpleNamespace(method="GET", url="https://example.com/{{first_name}}/{{last_name}}", headers={}, params={}, body=None, timeout=10.0),
        response=SimpleNamespace(expect="json", map={"domain": "d"}),
        secrets=[],
        retry=None,
    )
    enr = enr_mod.TemplateEnricher(template=tpl_person, sketch_id="s1", scan_id="c1")
    enr._resolved_secrets = {"secrets.API_KEY": "secret123"}
    person = Individual(full_name="Imran Paul Mall", first_name="Imran", last_name="Mall")
    vals = enr._build_template_values(person)
    assert vals["full_name"] == "Imran Paul Mall"
    assert vals["first_name"] == "Imran"
    assert vals["last_name"] == "Mall"
    assert vals["secrets.API_KEY"] == "secret123"

    # 2. Verify 1-to-many postprocess creates ALL 3 relationships (not truncated by zip!) with HAS_DOMAIN
    enr.create_node = MagicMock()
    enr.create_relationship = MagicMock()
    enr.log_graph_message = MagicMock()
    d1, d2, d3 = Domain(domain="a.example.com"), Domain(domain="b.example.com"), Domain(domain="c.example.com")
    enr._result_pairs = [(person, d1), (person, d2), (person, d3)]
    enr.postprocess([d1, d2, d3], [person])
    assert enr.create_relationship.call_count == 3
    for call in enr.create_relationship.call_args_list:
        assert call.args[2] == "HAS_DOMAIN"

    # 3. Verify custom relationship override works
    tpl_person.output = types_mod.TemplateOutput(type="Domain", is_array=True, relationship="MENTIONED_ON_DOMAIN")
    enr.create_relationship.reset_mock()
    enr.postprocess([d1, d2], [person])
    assert enr.create_relationship.call_count == 3
    assert enr.create_relationship.call_args_list[0].args[2] == "MENTIONED_ON_DOMAIN"

    # 4. Verify SocialAccount default preserves HAS_SOCIAL_ACCOUNT
    tpl_person.output = types_mod.TemplateOutput(type="SocialAccount", is_array=False)
    enr.create_relationship.reset_mock()
    enr._result_pairs = [(person, d1)]
    enr.postprocess([d1], [person])
    assert enr.create_relationship.call_args_list[0].args[2] == "HAS_SOCIAL_ACCOUNT"
