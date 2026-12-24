"""Unit tests for machine_base.py: depth limit, per-type cap, de-duplication, CDN filter.

Every sub-enricher is a fake registered in a fake registry. cdn_networks() is
also stubbed in each test, so no HTTP request is made.
"""

import asyncio
import ipaddress
import itertools
from collections import defaultdict
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest

from flowsint_enrichers import machine_base as mb
from flowsint_types.domain import Domain
from flowsint_types.ip import Ip
from flowsint_types.website import Website

ETH = "0x52908400098527886E0F7030069857D2E4169EE7"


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
        if name not in self._specs:
            raise AssertionError(f"unexpected step {name}")
        callback, out_type = self._specs[name]
        self.params[name].append(params or {})
        return FakeSub(callback, out_type, self, name)


def make_machine(root_steps, rules, step_params=None, params=None):
    class TestMachine(mb.MachineEnricher):
        ROOT_STEPS = root_steps
        RULES = rules
        STEP_PARAMS = step_params or {}

        @classmethod
        def name(cls) -> str:
            return "test_machine"

        @classmethod
        def category(cls) -> str:
            return "Generic"

        @classmethod
        def key(cls) -> str:
            return "domain"

    settings = {"skip_cdn_ips": "no"}
    settings.update(params or {})
    return TestMachine(
        sketch_id="sketch-1",
        scan_id="scan-1",
        graph_service=MagicMock(),
        params=settings,
    )


def use_registry(monkeypatch, specs):
    registry = FakeRegistry(specs)
    monkeypatch.setattr(mb, "ENRICHER_REGISTRY", registry)
    return registry


class CdnResponse:
    def __init__(self, text: str):
        self.text = text


def test_cdn_networks_parses_the_live_lists(monkeypatch):
    calls = []

    async def fake_get(url, **kwargs):
        calls.append(url)
        if url.endswith("ips-v4"):
            return CdnResponse("104.16.0.0/13\nnot-a-prefix\n")
        return CdnResponse("2606:4700::/32\n")

    monkeypatch.setattr(mb.oh, "get", fake_get)

    nets = asyncio.run(mb.cdn_networks())

    assert [str(n) for n in nets] == ["104.16.0.0/13", "2606:4700::/32"]
    assert calls == [
        "https://www.cloudflare.com/ips-v4",
        "https://www.cloudflare.com/ips-v6",
    ]


def test_cdn_networks_falls_back_to_the_published_ranges(monkeypatch):
    async def broken_get(url, **kwargs):
        raise mb.oh.SourceError("offline")

    monkeypatch.setattr(mb.oh, "get", broken_get)

    nets = asyncio.run(mb.cdn_networks())

    assert len(nets) == len(mb.CLOUDFLARE_FALLBACK)
    assert all(isinstance(n, (ipaddress.IPv4Network, ipaddress.IPv6Network)) for n in nets)


def test_depth_limit_stops_after_max_depth_levels(monkeypatch):
    counter = itertools.count(1)

    def root_step(_item):
        return [Ip(address="1.1.1.1")]

    def ip_step(_item):
        return [Ip(address=f"10.0.0.{next(counter)}")]

    registry = use_registry(
        monkeypatch, {"root_step": (root_step, Ip), "ip_step": (ip_step, Ip)}
    )
    machine = make_machine(["root_step"], {"Ip": ["ip_step"]}, params={"max_depth": "2"})
    root = Domain(domain="acme.org")

    stats = asyncio.run(machine.run_machine(root))

    assert stats["levels"] == 2
    assert stats["steps"] == 2
    assert len(registry.executed["root_step"]) == 1
    assert len(registry.executed["ip_step"]) == 1


def test_depth_limit_of_one_runs_only_the_root_steps(monkeypatch):
    def root_step(_item):
        return [Ip(address="1.1.1.1")]

    def ip_step(_item):
        raise AssertionError("must not run at depth 1")

    registry = use_registry(
        monkeypatch, {"root_step": (root_step, Ip), "ip_step": (ip_step, Ip)}
    )
    machine = make_machine(["root_step"], {"Ip": ["ip_step"]}, params={"max_depth": "1"})

    stats = asyncio.run(machine.run_machine(Domain(domain="acme.org")))

    assert stats["levels"] == 1
    assert stats["steps"] == 1
    assert registry.executed["ip_step"] == []


def test_zero_depth_does_nothing(monkeypatch):
    registry = use_registry(monkeypatch, {"root_step": (lambda _i: [], Ip)})
    machine = make_machine(["root_step"], {}, params={"max_depth": "0"})

    stats = asyncio.run(machine.run_machine(Domain(domain="acme.org")))

    assert stats == {"steps": 0, "entities": 0, "skipped_cdn": 0, "levels": 0}
    assert registry.executed["root_step"] == []


def test_per_type_cap_limits_the_frontier(monkeypatch):
    def root_step(_item):
        return [Domain(domain=f"h{i}.acme.org") for i in range(5)]

    def domain_step(_item):
        return []

    usage = use_registry(
        monkeypatch, {"root_step": (root_step, Domain), "domain_step": (domain_step, Domain)}
    )
    machine = make_machine(
        ["root_step"],
        {"Domain": ["domain_step"]},
        params={"max_depth": "2", "max_per_type": "2"},
    )

    stats = asyncio.run(machine.run_machine(Domain(domain="acme.org")))

    assert stats["entities"] == 2
    followed = [item["domain"] for item in usage.executed["domain_step"]]
    assert followed == ["h0.acme.org", "h1.acme.org"]


def test_cap_applies_per_type_not_across_types(monkeypatch):
    def domain_root(_item):
        return [Domain(domain=f"h{i}.acme.org") for i in range(3)]

    def ip_root(_item):
        return [Ip(address=f"10.0.0.{i}") for i in range(1, 4)]

    use_registry(
        monkeypatch,
        {"domain_root": (domain_root, Domain), "ip_root": (ip_root, Ip)},
    )
    machine = make_machine(
        ["domain_root", "ip_root"], {}, params={"max_depth": "1", "max_per_type": "2"}
    )

    stats = asyncio.run(machine.run_machine(Domain(domain="acme.org")))

    assert stats["entities"] == 4


def test_duplicate_entities_in_one_level_are_visited_once(monkeypatch):
    def domain_root(_item):
        return [Domain(domain="a.acme.org"), Domain(domain="a.acme.org")]

    def ip_root(_item):
        return [Ip(address="1.1.1.1")]

    use_registry(
        monkeypatch,
        {"domain_root": (domain_root, Domain), "ip_root": (ip_root, Ip)},
    )
    machine = make_machine(["domain_root", "ip_root"], {}, params={"max_depth": "1"})

    stats = asyncio.run(machine.run_machine(Domain(domain="acme.org")))

    assert stats["entities"] == 2


def test_the_root_entity_is_never_followed_again(monkeypatch):
    def root_step(_item):
        return [Domain(domain="acme.org")]

    registry = use_registry(
        monkeypatch,
        {"root_step": (root_step, Domain), "domain_step": (lambda _i: [], Domain)},
    )
    machine = make_machine(["root_step"], {"Domain": ["domain_step"]}, params={"max_depth": "2"})

    stats = asyncio.run(machine.run_machine(Domain(domain="acme.org")))

    assert stats["entities"] == 0
    assert registry.executed["domain_step"] == []


def test_no_follow_steps_contribute_no_frontier(monkeypatch):
    def wayback(_item):
        return [Website(url="https://web.archive.org/x")]

    def website_step(_item):
        raise AssertionError("an archived URL must not be followed")

    registry = use_registry(
        monkeypatch,
        {"domain_to_wayback_urls": (wayback, Website), "website_step": (website_step, Website)},
    )
    machine = make_machine(
        ["domain_to_wayback_urls"], {"Website": ["website_step"]}, params={"max_depth": "2"}
    )

    stats = asyncio.run(machine.run_machine(Domain(domain="acme.org")))

    assert stats["entities"] == 0
    assert registry.executed["website_step"] == []


def test_cdn_addresses_are_skipped_when_enabled(monkeypatch):
    async def fake_cdn():
        return [ipaddress.ip_network("104.16.0.0/13")]

    monkeypatch.setattr(mb, "cdn_networks", fake_cdn)

    def root_step(_item):
        return [Ip(address="104.16.5.5"), Ip(address="8.8.8.8")]

    use_registry(monkeypatch, {"root_step": (root_step, Ip)})
    machine = make_machine(["root_step"], {}, params={"max_depth": "1", "skip_cdn_ips": "yes"})

    stats = asyncio.run(machine.run_machine(Domain(domain="acme.org")))

    assert stats["skipped_cdn"] == 1
    assert stats["entities"] == 1


def test_cdn_networks_are_not_fetched_when_skipping_is_off(monkeypatch):
    async def must_not_fetch():
        raise AssertionError("cdn_networks called while skip_cdn_ips=no")

    monkeypatch.setattr(mb, "cdn_networks", must_not_fetch)

    def root_step(_item):
        return [Ip(address="104.16.5.5"), Ip(address="8.8.8.8")]

    use_registry(monkeypatch, {"root_step": (root_step, Ip)})
    machine = make_machine(["root_step"], {}, params={"max_depth": "1", "skip_cdn_ips": "no"})

    stats = asyncio.run(machine.run_machine(Domain(domain="acme.org")))

    assert stats["entities"] == 2


def test_a_failing_step_is_logged_and_does_not_stop_the_machine(monkeypatch):
    def ok_step(_item):
        return [Ip(address="8.8.8.8")]

    def broken_step(_item):
        raise RuntimeError("upstream down")

    use_registry(
        monkeypatch, {"ok_step": (ok_step, Ip), "broken_step": (broken_step, Ip)}
    )
    machine = make_machine(["ok_step", "broken_step"], {}, params={"max_depth": "1"})

    stats = asyncio.run(machine.run_machine(Domain(domain="acme.org")))

    assert stats["steps"] == 2
    assert stats["entities"] == 1


def test_dict_results_are_validated_into_the_declared_output_type(monkeypatch):
    def root_step(_item):
        return [{"domain": "sub.acme.org", "root": False}]

    use_registry(monkeypatch, {"root_step": (root_step, Domain)})
    machine = make_machine(["root_step"], {}, params={"max_depth": "1"})

    stats = asyncio.run(machine.run_machine(Domain(domain="acme.org")))

    assert stats["entities"] == 1


def test_results_of_an_unexpected_type_are_dropped(monkeypatch):
    def root_step(_item):
        return [Ip(address="8.8.8.8")]

    use_registry(monkeypatch, {"root_step": (root_step, Domain)})
    machine = make_machine(["root_step"], {}, params={"max_depth": "1"})

    stats = asyncio.run(machine.run_machine(Domain(domain="acme.org")))

    assert stats["entities"] == 0


def test_step_params_are_passed_to_the_sub_enricher(monkeypatch):
    registry = use_registry(monkeypatch, {"root_step": (lambda _i: [], Ip)})
    machine = make_machine(
        ["root_step"],
        {},
        step_params={"root_step": {"max_results": "5"}},
        params={"max_depth": "1"},
    )

    asyncio.run(machine.run_machine(Domain(domain="acme.org")))

    assert registry.params["root_step"] == [{"max_results": "5"}]


def test_scan_wraps_each_root_with_its_stats(monkeypatch):
    machine = make_machine(["root_step"], {})
    stats = {"steps": 1, "entities": 0, "skipped_cdn": 0, "levels": 1}

    async def fake_run(root):
        return stats

    monkeypatch.setattr(machine, "run_machine", fake_run)
    roots = [Domain(domain="a.acme.org"), Domain(domain="b.acme.org")]

    out = asyncio.run(machine.scan(roots))

    assert out == [{"item": roots[0], "stats": stats}, {"item": roots[1], "stats": stats}]


def test_postprocess_logs_a_summary_and_returns_no_new_nodes():
    machine = make_machine(["root_step"], {})
    stats = {"steps": 3, "entities": 4, "skipped_cdn": 1, "levels": 2}

    out = machine.postprocess([{"item": Domain(domain="acme.org"), "stats": stats}])

    assert out == []
    machine.graph_service.log_graph_message.assert_called_once()
    message = machine.graph_service.log_graph_message.call_args.args[0]
    assert "3 enrichers" in message and "4 entities" in message and "1 CDN" in message


def test_key_includes_the_type_and_ignores_the_node_label():
    assert mb.MachineEnricher._key(Domain(domain="acme.org")) == (
        mb.MachineEnricher._key(Domain(domain="acme.org", nodeLabel="something else"))
    )
    assert mb.MachineEnricher._key(Domain(domain="acme.org")) != mb.MachineEnricher._key(
        Ip(address="8.8.8.8")
    )
