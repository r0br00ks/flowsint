"""Tests for deploy/patch_retire_enrichers.py — broken originals hidden, files intact.

The patched modules are loaded for real (imports only, no scan), proving they stay importable
while losing their registry entry. The overlay replacements must exist.
"""

import pytest

from flowsint_enrichers.registry import ENRICHER_REGISTRY
from tests.deploy.helpers import (
    DEPLOY,
    REPO_ROOT,
    copy_upstream,
    load_module,
    load_patch,
)

# (upstream file, enricher name, class, replacement name, replacement overlay file)
TARGETS = [
    (
        "flowsint-enrichers/src/flowsint_enrichers/domain/to_whois.py",
        "domain_to_whois",
        "WhoisEnricher",
        "domain_to_whois_rdap",
        "overlay/enrichers/domain/to_whois_rdap.py",
    ),
    (
        "flowsint-enrichers/src/flowsint_enrichers/website/to_subdomain.py",
        "website_to_subdomains",
        "WebsiteToSubdomains",
        "domain_to_subdomains_passive",
        "overlay/enrichers/domain/to_subdomains_passive.py",
    ),
]


@pytest.mark.parametrize("target", TARGETS, ids=[t[1] for t in TARGETS])
def test_decorator_removed_and_replacement_named(tmp_path, target):
    rel, name, _, replacement, _ = target
    root = copy_upstream(tmp_path, *(t[0] for t in TARGETS))
    load_patch("patch_retire_enrichers").patch(root)
    text = (root / rel).read_text()

    assert "@flowsint_enricher" not in text
    assert "# Retired by deploy/patch_retire_enrichers.py" in text
    assert replacement in text
    assert f'return "{name}"' in text  # the class itself is untouched


@pytest.mark.parametrize("target", TARGETS, ids=[t[1] for t in TARGETS])
def test_importable_but_not_registered(tmp_path, target):
    rel, name, cls_name, _, _ = target
    original = load_module(REPO_ROOT, rel, f"e3_original_{name}")
    assert ENRICHER_REGISTRY.enricher_exists(name)
    registered = ENRICHER_REGISTRY._enrichers[name]

    root = copy_upstream(tmp_path, *(t[0] for t in TARGETS))
    load_patch("patch_retire_enrichers").patch(root)
    retired = load_module(root, rel, f"e3_retired_{name}")

    # The class still exists and works, but loading it registers nothing.
    assert getattr(retired, cls_name).name() == name
    assert ENRICHER_REGISTRY._enrichers[name] is registered
    assert getattr(original, cls_name) is registered


@pytest.mark.parametrize("target", TARGETS, ids=[t[1] for t in TARGETS])
def test_replacement_exists_in_overlay(target):
    assert (DEPLOY / target[4]).is_file()


def test_double_apply_fails_loudly(tmp_path):
    root = copy_upstream(tmp_path, *(t[0] for t in TARGETS))
    patch = load_patch("patch_retire_enrichers").patch
    patch(root)
    with pytest.raises(AssertionError, match="already patched"):
        patch(root)


def test_changed_upstream_fails_loudly(tmp_path):
    rel = TARGETS[0][0]
    root = copy_upstream(tmp_path, *(t[0] for t in TARGETS))
    p = root / rel
    p.write_text(p.read_text().replace("@flowsint_enricher\n", ""))
    with pytest.raises(AssertionError, match="review this patch"):
        load_patch("patch_retire_enrichers").patch(root)
