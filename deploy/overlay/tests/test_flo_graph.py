"""flo_graph.summarize_sketch reads finding severity/title/component from the flattened Neo4j property shape, with a fallback to the old label."""

import sys
from pathlib import Path
from typing import Any, Callable, Dict, List

import pytest

# flo_graph lives in deploy/overlay/api (copied into the api app at build time); make it importable.
_API = Path(__file__).resolve().parents[3] / "deploy" / "overlay" / "api"
if str(_API) not in sys.path:
    sys.path.insert(0, str(_API))

import flo_graph  # noqa: E402
from flowsint_core.core.graph.serializer import GraphSerializer  # noqa: E402
from flowsint_types.finding import Finding  # noqa: E402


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


def _serialized_row(finding: Finding) -> Dict[str, Any]:
    """Turn a Finding into the row flo_graph's Cypher query returns, using the REAL serializer.

    GraphSerializer.flowsint_type_to_neo4j_dict flattens the model to dot-notation keys
    (nodeProperties.severity, ...), which is exactly how the node is stored in Neo4j. Mapping those
    keys to the query's aliases keeps this test honest: if flo_graph ever read n.severity instead of
    n.`nodeProperties.severity`, the real node would have no such key and this test's shape would
    diverge from what the query produces.
    """
    flat = GraphSerializer.flowsint_type_to_neo4j_dict(finding)
    return {
        "label": flat.get("nodeLabel"),
        "severity": flat.get("nodeProperties.severity"),
        "title": flat.get("nodeProperties.title"),
        "component": flat.get("nodeProperties.component"),
    }


def test_new_format_reads_the_real_property_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    domains = ["example.com", "gone.example.com"]
    findings = [
        _serialized_row(Finding(finding_id="urlhaus-1", title="Malware URL: http://example.com/a", severity="High", component="example.com")),
        _serialized_row(Finding(finding_id="urlhaus-2", title="Phishing URL: http://gone.example.com/b", severity="Medium", component="gone.example.com")),
    ]
    _install(monkeypatch, domains, findings, lambda h: h == "example.com")

    out = _summary(None)

    assert out["findings"]["by_severity"] == {"high": 1, "medium": 1}
    # The finding on the non-resolving host is filtered out; the survivor shows its title, not its id.
    assert out["findings"]["top"] == ["Malware URL: http://example.com/a"]


def test_the_finding_query_reads_the_flattened_nodeProperties_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    queries: List[str] = []

    def _q(cypher: str, **params: Any) -> List[Dict[str, Any]]:
        queries.append(cypher)
        if "MATCH (n:finding" in cypher:
            return []
        if "RETURN n.nodeType AS t" in cypher:
            return []
        return []

    monkeypatch.setattr(flo_graph, "_q", _q)
    monkeypatch.setattr(flo_graph, "_resolves", lambda host: False)

    flo_graph.summarize_sketch("sketch")

    finding_q = next(q for q in queries if "MATCH (n:finding" in q)
    for key in ("severity", "title", "component"):
        assert f"`nodeProperties.{key}`" in finding_q
    assert "n.severity" not in finding_q  # the bare name is a null property on the node


def test_old_label_is_the_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    # Findings stored before the stable-label change: severity/component live only in the old label and the
    # properties are absent, so flo_graph must parse the "[Severity] title" label.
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
