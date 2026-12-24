"""Dangling-CNAME / subdomain-takeover detector, with the DNS helper stubbed (no resolver contacted).

The detector only flags a CNAME target whose A lookup returns DNS Status 3 (NXDOMAIN). SERVFAIL
(Status 2), NOERROR-with-no-data (Status 0, empty Answer), a target that still resolves, and a
resolver timeout/transport error must all emit nothing — a transient resolver failure is not a
takeover signal.
"""

import asyncio
import hashlib
from typing import Any, Dict, List, Tuple

from flowsint_enrichers import dns_doh
from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.domain.to_takeover_candidates import DomainToTakeoverCandidates
from flowsint_types.domain import Domain

NXDOMAIN = 3
SERVFAIL = 2
NOERROR = 0


def _cname(data: str) -> Dict[str, Any]:
    return {"name": "sub.example.com", "type": "CNAME", "ttl": 300, "data": data}


def _a(data: str = "1.2.3.4") -> Dict[str, Any]:
    return {"name": "target", "type": "A", "ttl": 300, "data": data}


def _raising_query(exc: Exception):
    async def _query(name, rtype, dnssec=False):
        raise exc

    return _query


def _stub_dns(
    monkeypatch,
    cnames: Dict[Tuple[str, str], Tuple[List[Dict], bool]] = None,
    a_status: Dict[Tuple[str, str], Any] = None,
):
    """Stub dns_doh.query (CNAME chain) and dns_doh.query_status (A lookup). ``a_status`` maps
    ``(name, 'A')`` to ``(status, records)`` or an Exception to raise (e.g. a timeout)."""
    cnames = cnames or {}
    a_status = a_status or {}
    calls: List[Tuple[str, str, str]] = []

    async def _query(name, rtype, dnssec=False):
        calls.append(("query", name.lower().rstrip("."), rtype))
        return cnames.get((name.lower().rstrip("."), rtype), ([], False))

    async def _query_status(name, rtype, dnssec=False):
        calls.append(("query_status", name.lower().rstrip("."), rtype))
        result = a_status.get((name.lower().rstrip("."), rtype), (NOERROR, []))
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(dns_doh, "query", _query)
    monkeypatch.setattr(dns_doh, "query_status", _query_status)
    return calls


def _run(enricher, items):
    results = asyncio.run(enricher.scan(items))
    return enricher.postprocess(results, items)


def _id(host: str, target: str) -> str:
    return "takeover-" + hashlib.sha256(f"{host}|{target}".encode()).hexdigest()[:16]


def _github_cnames() -> Dict[Tuple[str, str], Tuple[List[Dict], bool]]:
    return {("sub.example.com", "CNAME"): ([_cname("foo.github.io")], False)}


def test_metadata() -> None:
    assert DomainToTakeoverCandidates.name() == "domain_to_takeover_candidates"
    assert DomainToTakeoverCandidates.category() == "Domain"
    assert DomainToTakeoverCandidates.key() == "domain"
    assert DomainToTakeoverCandidates.input_schema()["type"] == "Domain"
    assert DomainToTakeoverCandidates.output_schema()["type"] == "Finding"
    assert DomainToTakeoverCandidates.RELATIONSHIP == "HAS_FINDING"


def test_nxdomain_emits_the_finding(make_enricher, monkeypatch) -> None:
    calls = _stub_dns(
        monkeypatch,
        cnames=_github_cnames(),
        a_status={("foo.github.io", "A"): (NXDOMAIN, [])},
    )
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
    assert ("query_status", "foo.github.io", "A") in calls  # the target's status was checked over DNS, not HTTP


def test_servfail_emits_no_finding(make_enricher, monkeypatch) -> None:
    _stub_dns(
        monkeypatch,
        cnames=_github_cnames(),
        a_status={("foo.github.io", "A"): (SERVFAIL, [])},
    )

    findings = _run(make_enricher(DomainToTakeoverCandidates, {}), [Domain(domain="sub.example.com")])

    assert findings == []


def test_noerror_with_empty_answer_is_nodata_and_emits_nothing(make_enricher, monkeypatch) -> None:
    _stub_dns(
        monkeypatch,
        cnames=_github_cnames(),
        a_status={("foo.github.io", "A"): (NOERROR, [])},
    )

    findings = _run(make_enricher(DomainToTakeoverCandidates, {}), [Domain(domain="sub.example.com")])

    assert findings == []


def test_timeout_emits_no_finding(make_enricher, monkeypatch) -> None:
    _stub_dns(
        monkeypatch,
        cnames=_github_cnames(),
        a_status={("foo.github.io", "A"): oh.SourceError("timed out")},
    )

    findings = _run(make_enricher(DomainToTakeoverCandidates, {}), [Domain(domain="sub.example.com")])

    assert findings == []


def test_a_matching_cname_that_resolves_is_not_reported(make_enricher, monkeypatch) -> None:
    _stub_dns(
        monkeypatch,
        cnames=_github_cnames(),
        a_status={("foo.github.io", "A"): (NOERROR, [_a()])},
    )

    findings = _run(make_enricher(DomainToTakeoverCandidates, {}), [Domain(domain="sub.example.com")])

    assert findings == []


def test_the_cname_chain_is_followed(make_enricher, monkeypatch) -> None:
    _stub_dns(
        monkeypatch,
        cnames={
            ("sub.example.com", "CNAME"): ([_cname("a.custom.com")], False),
            ("a.custom.com", "CNAME"): ([_cname("foo.gitlab.io")], False),
        },
        a_status={("foo.gitlab.io", "A"): (NXDOMAIN, [])},
    )

    findings = _run(make_enricher(DomainToTakeoverCandidates, {}), [Domain(domain="sub.example.com")])

    assert len(findings) == 1
    assert findings[0].service == "GitLab Pages"
    assert findings[0].cname_target == "foo.gitlab.io"


def test_a_cname_to_an_unfingerprinted_service_is_ignored(make_enricher, monkeypatch) -> None:
    _stub_dns(
        monkeypatch,
        cnames={("sub.example.com", "CNAME"): ([_cname("legacy.example.net")], False)},
        a_status={("legacy.example.net", "A"): (NXDOMAIN, [])},
    )

    findings = _run(make_enricher(DomainToTakeoverCandidates, {}), [Domain(domain="sub.example.com")])

    assert findings == []


def test_no_cname_is_not_a_finding(make_enricher, monkeypatch) -> None:
    _stub_dns(monkeypatch)

    findings = _run(make_enricher(DomainToTakeoverCandidates, {}), [Domain(domain="sub.example.com")])

    assert findings == []


def test_a_cname_lookup_timeout_ends_the_chain_without_a_finding(make_enricher, monkeypatch) -> None:
    # If the CNAME chain itself times out, there is nothing to flag — the whole item yields nothing.
    monkeypatch.setattr(dns_doh, "query", _raising_query(oh.SourceError("timed out")))

    findings = _run(make_enricher(DomainToTakeoverCandidates, {}), [Domain(domain="sub.example.com")])

    assert findings == []


def test_the_finding_id_is_stable_across_runs(make_enricher, monkeypatch) -> None:
    _stub_dns(
        monkeypatch,
        cnames={("sub.example.com", "CNAME"): ([_cname("foo.netlify.app")], False)},
        a_status={("foo.netlify.app", "A"): (NXDOMAIN, [])},
    )

    first = _run(make_enricher(DomainToTakeoverCandidates, {}), [Domain(domain="sub.example.com")])
    second = _run(make_enricher(DomainToTakeoverCandidates, {}), [Domain(domain="sub.example.com")])

    assert [f.finding_id for f in first] == [f.finding_id for f in second]
    assert first[0].nodeLabel == first[0].finding_id  # the graph MERGEs on the stable id, not the title
