"""Tests for sub-tool filtering (skip_steps in MachineEnricher and sources in DomainToSubdomainsPassive)."""

import asyncio
from collections import defaultdict
from typing import Any, Dict, List
from unittest.mock import MagicMock

from flowsint_enrichers import machine_base as mb
from flowsint_enrichers.domain.to_subdomains_passive import DomainToSubdomainsPassive
from flowsint_types.domain import Domain


class _FakeSub:
    def __init__(self, name: str, log: List[str]):
        self._name = name
        self._log = log
        self.OutputType = Domain

    async def execute(self, _data: List[Dict[str, Any]]):
        self._log.append(self._name)
        return []


class _FakeRegistry:
    def __init__(self):
        self.called: List[str] = []

    def get_enricher(self, name, sketch_id, scan_id, vault=None, params=None, **kwargs):
        return _FakeSub(name, self.called)


class _DummyMachine(mb.MachineEnricher):
    ROOT_STEPS = ["step_free_a", "step_shodan", "step_github"]
    RULES = {}

    @classmethod
    def name(cls) -> str:
        return "dummy_machine"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"


def test_machine_skip_steps_omits_unchecked_subtools(monkeypatch) -> None:
    reg = _FakeRegistry()
    monkeypatch.setattr(mb, "ENRICHER_REGISTRY", reg)

    m = _DummyMachine(
        sketch_id="s1",
        scan_id="c1",
        graph_service=MagicMock(),
        params={"max_depth": "1", "skip_cdn_ips": "no", "skip_steps": "step_shodan, step_github"},
    )
    stats = asyncio.run(m.run_machine(Domain(domain="example.com")))
    assert reg.called == ["step_free_a"]
    assert stats["steps"] == 1


def test_subdomains_passive_sources_filter_skips_unchecked(monkeypatch) -> None:
    called: List[str] = []

    async def mk_fn(label: str):
        async def _fn(_self, d: str) -> List[str]:
            called.append(label)
            return [f"{label}.{d}"]

        return _fn

    enr = DomainToSubdomainsPassive(
        sketch_id="s1",
        scan_id="c1",
        graph_service=MagicMock(),
        params={"sources": "certspotter,urlscan"},
    )
    for attr, label in (
        ("_certspotter", "certspotter"),
        ("_hackertarget", "hackertarget"),
        ("_urlscan", "urlscan"),
        ("_shodan", "shodan"),
        ("_subdomaincenter", "subdomain.center"),
        ("_rapiddns", "rapiddns"),
    ):
        async def _stub(_d: str, _lbl: str = label) -> List[str]:
            called.append(_lbl)
            return [f"{_lbl}.example.com"]

        monkeypatch.setattr(enr, attr, _stub)

    found = asyncio.run(enr.fetch(Domain(domain="example.com")))
    assert set(called) == {"certspotter", "urlscan"}
    assert "certspotter.example.com" in found
    assert "urlscan.example.com" in found
    assert "shodan.example.com" not in found
