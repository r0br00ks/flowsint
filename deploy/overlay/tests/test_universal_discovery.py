"""Tests for dynamic RunAll machines (2-layer discovery vs 4-layer deep pivot) and organization_to_brand_domains."""

import asyncio
from unittest.mock import MagicMock

from flowsint_enrichers.domain import machine_run_all as mra
from flowsint_enrichers.organization import to_brand_domains as tbd
from flowsint_types.organization import Organization


def test_brand_slugs_strips_legal_suffixes() -> None:
    assert tbd.brand_slugs("Techbrooks") == ["techbrooks"]
    assert tbd.brand_slugs("Trupanion Inc.") == ["trupanion"]
    assert tbd.brand_slugs("Acme Cloud LLC") == ["acmecloud", "acme-cloud"]


def test_org_to_brand_domains_resolves_live_tlds(monkeypatch) -> None:
    async def fake_resolves(domain: str) -> bool:
        return domain in {"techbrooks.ca", "techbrooks.com"}

    monkeypatch.setattr(tbd, "_resolves", fake_resolves)
    enr = tbd.OrganizationToBrandDomains(sketch_id="s1", scan_id="c1", graph_service=MagicMock())
    hits = asyncio.run(enr.fetch(Organization(name="Techbrooks")))
    assert set(hits) == {"techbrooks.ca", "techbrooks.com"}
    nodes = enr.build(Organization(name="Techbrooks"), hits)
    assert {n.domain for n in nodes} == {"techbrooks.ca", "techbrooks.com"}


def test_run_all_discovery_vs_deep_pivot_depths() -> None:
    def default_depth(cls) -> str:
        for p in cls.get_params_schema():
            if p["name"] == "max_depth":
                return p["default"]
        return ""

    # Broad discovery layer stops at 2
    assert default_depth(mra.RunAllOrganization) == "2"
    assert default_depth(mra.RunAllIndividual) == "2"
    assert default_depth(mra.RunAllFinding) == "2"

    # Specific targets pivot deeply (4)
    assert default_depth(mra.RunAllDomain) == "4"
    assert default_depth(mra.RunAllWebsite) == "4"
    assert default_depth(mra.RunAllIp) == "4"
    assert default_depth(mra.RunAllEmail) == "4"
    assert default_depth(mra.RunAllUsername) == "4"
    assert default_depth(mra.RunAllCryptoWallet) == "4"
    assert default_depth(mra.RunAllCve) == "4"
    assert default_depth(mra.RunAllAsn) == "4"
    assert default_depth(mra.RunAllPhone) == "4"
