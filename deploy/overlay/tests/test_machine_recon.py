"""Tests for MachineDomainRecon, MachineWebsiteRecon, MachineUsernameRecon and SHARED_RULES."""

import asyncio
from collections import defaultdict
from typing import Any, Dict, List
from unittest.mock import MagicMock

from flowsint_enrichers import machine_base as mb
from flowsint_enrichers.domain.machine_domain_recon import MachineDomainRecon
from flowsint_enrichers.social.machine_username_recon import MachineUsernameRecon
from flowsint_enrichers.website.machine_website_recon import MachineWebsiteRecon
from flowsint_types.domain import Domain
from flowsint_types.website import Website


class FakeSub:
    def __init__(self, callback, out_type, registry, name):
        self._callback = callback
        self.OutputType = out_type
        self._registry = registry
        self._name = name

    async def execute(self, data: List[Dict[str, Any]]):
        self._registry.executed[self._name].append(data[0])
        return self._callback(data[0])


class FakeRegistry:
    def __init__(self, specs: Dict[str, tuple]):
        self._specs = specs
        self.executed: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        self.params: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    def get_enricher(self, name, sketch_id, scan_id, vault=None, params=None, **kwargs):
        callback, out_type = self._specs.get(name, (lambda _i: [], Domain))
        self.params[name].append(params or {})
        return FakeSub(callback, out_type, self, name)


def test_shared_rules_and_domain_machine_include_new_enrichers() -> None:
    assert "ip_to_geo_ipwhois" in mb.IP_STEPS
    assert "asn_to_peers_peeringdb" in mb.SHARED_RULES["ASN"]
    assert "organization_to_domains_crtsh_org" in mb.SHARED_RULES["Organization"]
    assert "organization_to_legal_entities_gleif" in mb.SHARED_RULES["Organization"]
    assert "username_to_profiles_public" in mb.SHARED_RULES["Username"]
    assert "username_to_github_deep" in mb.SHARED_RULES["Username"]

    for name in (
        "domain_to_takeover_candidates",
        "domain_to_breaches_xposedornot",
        "domain_to_urlscan_scans",
        "domain_to_urlscan_ips",
        "domain_to_urlscan_technologies",
    ):
        assert name in MachineDomainRecon.ROOT_STEPS

    assert "domain_to_takeover_candidates" in MachineDomainRecon.RULES["Domain"]
    assert "username_to_profiles_public" in MachineUsernameRecon.ROOT_STEPS
    assert "username_to_github_deep" in MachineUsernameRecon.ROOT_STEPS


def test_domain_machine_hudsonrock_toggle_passes_authorized() -> None:
    m_off = MachineDomainRecon(sketch_id="s1", scan_id="c1", graph_service=MagicMock(), params={})
    assert "domain_to_infostealer_hudsonrock" not in m_off.root_steps()
    assert "domain_to_infostealer_hudsonrock" not in m_off.step_params()

    m_on = MachineDomainRecon(
        sketch_id="s1", scan_id="c1", graph_service=MagicMock(), params={"include_hudsonrock": "yes"}
    )
    assert "domain_to_infostealer_hudsonrock" in m_on.root_steps()
    assert m_on.step_params()["domain_to_infostealer_hudsonrock"] == {"authorized": "yes"}


def test_website_machine_chains_into_full_domain_recon_only_at_depth_one(monkeypatch) -> None:
    specs = {
        "website_to_domain": (lambda _i: [Domain(domain="trupanion.com")], Domain),
        "domain_to_subdomains_passive": (lambda _i: [Domain(domain="sub.trupanion.com")], Domain),
    }
    registry = FakeRegistry(specs)
    monkeypatch.setattr(mb, "ENRICHER_REGISTRY", registry)

    machine = MachineWebsiteRecon(
        sketch_id="s1",
        scan_id="c1",
        graph_service=MagicMock(),
        params={"max_depth": "3", "skip_cdn_ips": "no"},
    )
    stats = asyncio.run(machine.run_machine(Website(url="https://trupanion.com")))

    assert stats["levels"] == 3
    # Depth 0 ran website_to_domain on the website
    assert len(registry.executed["website_to_domain"]) == 1
    # Depth 1 ran full domain recon (e.g. breaches, urlscan, subdomains) on trupanion.com ONLY
    assert [d["domain"] for d in registry.executed["domain_to_breaches_xposedornot"]] == ["trupanion.com"]
    assert [d["domain"] for d in registry.executed["domain_to_subdomains_passive"]] == ["trupanion.com"]
    # Depth 2 ran only domain_to_ip and domain_to_takeover_candidates on sub.trupanion.com
    assert set(d["domain"] for d in registry.executed["domain_to_takeover_candidates"]) == {
        "trupanion.com",
        "sub.trupanion.com",
    }
    assert set(d["domain"] for d in registry.executed["domain_to_ip"]) == {
        "trupanion.com",
        "sub.trupanion.com",
    }
