"""flo_graph.summarize_sketch reads finding severity/title/component from node properties, with a fallback to the old label."""

import sys
from pathlib import Path
from typing import Any, Callable, Dict, List

import pytest

# flo_graph lives in deploy/overlay/api (copied into the api app at build time); make it importable.
_API = Path(__file__).resolve().parents[3] / "deploy" / "overlay" / "api"
if str(_API) not in sys.path:
    sys.path.insert(0, str(_API))

import flo_graph  # noqa: E402


def _install(
    monkeypatch: pytest.MonkeyPatch,
    domains: List[str],
    findings: List[Dict[str, Any]],
    resolve: Callable[[str], bool],
) -> None:
    """Route flo_graph's Neo4j/DNS calls to canned answers; no network, no Neo4j."""
    def _q(cypher: str, **params: Any) -> List[Dict[str, Any]]:
        if "RETURN n.nodeType AS t" in cypher:
            return [{"t": "domain", "c": len(domains)}, {"t": "finding", "c": len(findings)}]
        if "RETURN type(r) AS t" in cypher:
            return []
        if "MATCH (n:domain" in cypher:
            return [{"n": d} for d in domains]
        if "MATCH (n:finding" in cypher:
            return findings
        return []  # the per-type label() queries

    monkeypatch.setattr(flo_graph, "_q", _q)
    monkeypatch.setattr(flo_graph, "_resolves", lambda host: resolve(host))


def _summary(make: Any) -> Dict[str, Any]:
    return flo_graph.summarize_sketch("sketch", max_resolve=100)


def test_new_format_reads_properties(monkeypatch: pytest.MonkeyPatch) -> None:
    domains = ["example.com", "gone.example.com"]
    findings = [
        {"label": "urlhaus-1", "severity": "High", "title": "Malware URL: http://example.com/a", "component": "example.com"},
        {"label": "urlhaus-2", "severity": "Medium", "title": "Phishing URL: http://gone.example.com/b", "component": "gone.example.com"},
    ]
    _install(monkeypatch, domains, findings, lambda h: h == "example.com")

    out = _summary(None)

    assert out["findings"]["by_severity"] == {"high": 1, "medium": 1}
    # The finding on the non-resolving host is filtered out; the surviving finding shows its title, not its id.
    assert out["findings"]["top"] == ["Malware URL: http://example.com/a"]


def test_old_label_is_the_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    # Findings stored before the stable-label change: id-only label is absent, severity/component live in the
    # old "[Severity] title" label. The properties are None, so flo_graph must parse the label.
    domains = ["example.com", "gone.example.com"]
    findings = [
        {"label": "[High] example.com: TLS cert expired", "severity": None, "title": None, "component": None},
        {"label": "[Medium] gone.example.com: weak ciphers", "severity": None, "title": None, "component": None},
    ]
    _install(monkeypatch, domains, findings, lambda h: h == "example.com")

    out = _summary(None)

    assert out["findings"]["by_severity"] == {"high": 1, "medium": 1}
    assert out["findings"]["top"] == ["[High] example.com: TLS cert expired"]


def test_a_finding_with_no_host_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    # A finding whose component is not a host (e.g. a package name) must not be dropped as host noise.
    domains = ["example.com"]
    findings = [
        {"label": "dojo-1915", "severity": "High", "title": "SQL injection in lodash", "component": "lodash"},
    ]
    _install(monkeypatch, domains, findings, lambda h: True)

    out = _summary(None)

    assert out["findings"]["by_severity"] == {"high": 1}
    assert out["findings"]["top"] == ["SQL injection in lodash"]


def test_a_finding_on_an_ip_is_not_treated_as_a_host(monkeypatch: pytest.MonkeyPatch) -> None:
    # An IPv4 component must not match the hostname regex, so it is kept (not filtered as a non-resolving host).
    domains = ["example.com"]
    findings = [
        {"label": "urlhaus-3", "severity": "Low", "title": "Malware URL on 45.61.49.78", "component": "45.61.49.78"},
    ]
    _install(monkeypatch, domains, findings, lambda h: True)

    out = _summary(None)

    assert out["findings"]["by_severity"] == {"low": 1}
    assert out["findings"]["top"] == ["Malware URL on 45.61.49.78"]
