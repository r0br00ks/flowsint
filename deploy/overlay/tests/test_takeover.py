"""Dangling-CNAME / subdomain-takeover detector, with the DNS helper stubbed (no resolver contacted)."""

import asyncio
import hashlib
from typing import Any, Dict, List, Tuple

from flowsint_enrichers import dns_doh
from flowsint_enrichers.domain.to_takeover_candidates import DomainToTakeoverCandidates
from flowsint_types.domain import Domain


def _cname(data: str) -> Dict[str, Any]:
    return {"name": "sub.example.com", "type": "CNAME", "ttl": 300, "data": data}


def _a(data: str = "1.2.3.4") -> Dict[str, Any]:
    return {"name": "target", "type": "A", "ttl": 300, "data": data}


def _stub_dns(monkeypatch, answers: Dict[Tuple[str, str], Tuple[List[Dict], bool]]):
    calls: List[Tuple[str, str]] = []

    async def _query(name, rtype, dnssec=False):
        calls.append((name.lower().rstrip("."), rtype))
        return answers.get((name.lower().rstrip("."), rtype), ([], False))

    monkeypatch.setattr(dns_doh, "query", _query)
    return calls


def _run(enricher, items):
    results = asyncio.run(enricher.scan(items))
    return enricher.postprocess(results, items)


def _id(host: str, target: str) -> str:
    return "takeover-" + hashlib.sha256(f"{host}|{target}".encode()).hexdigest()[:16]


def test_metadata() -> None:
    assert DomainToTakeoverCandidates.name() == "domain_to_takeover_candidates"
    assert DomainToTakeoverCandidates.category() == "Domain"
    assert DomainToTakeoverCandidates.key() == "domain"
    assert DomainToTakeoverCandidates.input_schema()["type"] == "Domain"
    assert DomainToTakeoverCandidates.output_schema()["type"] == "Finding"
    assert DomainToTakeoverCandidates.RELATIONSHIP == "HAS_FINDING"


def test_a_dangling_cname_to_github_pages_is_a_finding(make_enricher, monkeypatch) -> None:
    answers = {
        ("sub.example.com", "CNAME"): ([_cname("foo.github.io")], False),
        ("foo.github.io", "A"): ([], False),
    }
    calls = _stub_dns(monkeypatch, answers)
    enricher = make_enricher(DomainToTakeoverCandidates, {})

    findings = _run(enricher, [Domain(domain="sub.example.com")])

    assert len(findings) == 1
    finding = findings[0]
    assert finding.finding_id == _id("sub.example.com", "foo.github.io")
    assert finding.severity == "High"
    assert finding.component == "sub.example.com"
    assert finding.cname_target == "foo.github.io"
    assert finding.service == "GitHub Pages"
    assert "takeover" in finding.title.lower()
    assert ("foo.github.io", "A") in calls  # the target's resolution was checked over DNS, not HTTP


def test_a_matching_cname_that_resolves_is_not_reported(make_enricher, monkeypatch) -> None:
    answers = {
        ("sub.example.com", "CNAME"): ([_cname("foo.github.io")], False),
        ("foo.github.io", "A"): ([_a()], False),
    }
    _stub_dns(monkeypatch, answers)
    enricher = make_enricher(DomainToTakeoverCandidates, {})

    findings = _run(enricher, [Domain(domain="sub.example.com")])

    assert findings == []


def test_the_cname_chain_is_followed(make_enricher, monkeypatch) -> None:
    answers = {
        ("sub.example.com", "CNAME"): ([_cname("a.custom.com")], False),
        ("a.custom.com", "CNAME"): ([_cname("foo.gitlab.io")], False),
        ("foo.gitlab.io", "CNAME"): ([], False),
        ("foo.gitlab.io", "A"): ([], False),
    }
    _stub_dns(monkeypatch, answers)
    enricher = make_enricher(DomainToTakeoverCandidates, {})

    findings = _run(enricher, [Domain(domain="sub.example.com")])

    assert len(findings) == 1
    assert findings[0].service == "GitLab Pages"
    assert findings[0].cname_target == "foo.gitlab.io"


def test_a_cname_to_an_unfingerprinted_service_is_ignored(make_enricher, monkeypatch) -> None:
    answers = {
        ("sub.example.com", "CNAME"): ([_cname("legacy.example.net")], False),
        ("legacy.example.net", "A"): ([], False),
    }
    _stub_dns(monkeypatch, answers)
    enricher = make_enricher(DomainToTakeoverCandidates, {})

    findings = _run(enricher, [Domain(domain="sub.example.com")])

    assert findings == []


def test_no_cname_is_not_a_finding(make_enricher, monkeypatch) -> None:
    _stub_dns(monkeypatch, {})
    enricher = make_enricher(DomainToTakeoverCandidates, {})

    findings = _run(enricher, [Domain(domain="sub.example.com")])

    assert findings == []


def test_the_finding_id_is_stable_across_runs(make_enricher, monkeypatch) -> None:
    answers = {
        ("sub.example.com", "CNAME"): ([_cname("foo.netlify.app")], False),
        ("foo.netlify.app", "A"): ([], False),
    }
    _stub_dns(monkeypatch, answers)

    first = _run(make_enricher(DomainToTakeoverCandidates, {}), [Domain(domain="sub.example.com")])
    second = _run(make_enricher(DomainToTakeoverCandidates, {}), [Domain(domain="sub.example.com")])

    assert [f.finding_id for f in first] == [f.finding_id for f in second]
    assert first[0].nodeLabel == first[0].finding_id  # the graph MERGEs on the stable id, not the title
