"""flo_graph: the serializer-derived property-shape regression guard (E2) and the read-only tool tests (E4).

E2 added the tests that pin flo_graph.summarize_sketch to the flattened ``nodeProperties.*`` property names
(they are the regression guard for that property shape) plus the old-label fallback. E4 added the unit tests for
the graph-tool helpers (severity tag parsing, the sensitive-host regex, DNS resolution, query_graph clamping and
``_q`` delegation). Both suites are kept here; the E4 tests are adapted to the current flo_graph API (severity now
lives in an inner function and the finding query returns label/severity/title/component columns).
"""

import importlib.util
import re
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List

import pytest

# flo_graph lives in deploy/overlay/api (copied into the api app at build time); make it importable both ways.
_API = Path(__file__).resolve().parents[3] / "deploy" / "overlay" / "api"
if str(_API) not in sys.path:
    sys.path.insert(0, str(_API))

import flo_graph  # noqa: E402
from flowsint_core.core.graph.serializer import GraphSerializer  # noqa: E402
from flowsint_types.finding import Finding  # noqa: E402

# E4 loads the same file as a fresh module so its monkeypatching is isolated from the E2 import above.
_PATH = Path(__file__).resolve().parents[1] / "api" / "flo_graph.py"
_SPEC = importlib.util.spec_from_file_location("flo_graph_under_test", _PATH)
fg = importlib.util.module_from_spec(_SPEC)
assert _SPEC.loader is not None
_SPEC.loader.exec_module(fg)


# ---------------------------------------------------------------------------
# E2: serializer-derived regression guard for the nodeProperties.* property names
# ---------------------------------------------------------------------------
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


# ---------------------------------------------------------------------------
# E4: read-only graph-tool unit tests
# ---------------------------------------------------------------------------
def test_severity_reads_the_bracketed_tag(monkeypatch):
    # Severity now comes from the flattened nodeProperties.severity key; when that key is absent the
    # bracketed "[Severity] title" label is parsed, case-insensitively, with a default of "info".
    rows = [
        {"label": "[Critical] TLS issue", "severity": None, "title": None, "component": None},
        {"label": "  [high] header missing", "severity": None, "title": None, "component": None},
        {"label": "no tag", "severity": None, "title": None, "component": None},
    ]

    def fake_q(cypher, **params):
        if "MATCH (n:finding" in cypher:
            return rows
        return []

    monkeypatch.setattr(fg, "_q", fake_q)
    monkeypatch.setattr(fg, "_resolves", lambda host: True)

    summary = fg.summarize_sketch("sketch-1", max_resolve=0)

    assert summary["findings"]["by_severity"] == {"critical": 1, "high": 1, "info": 1}


def test_sensitive_regex_flags_high_value_hosts_only():
    assert fg.SENSITIVE.search("dev.acme.org")
    assert fg.SENSITIVE.search("admin-portal.acme.org")
    assert fg.SENSITIVE.search("api2.acme.org")
    assert not fg.SENSITIVE.search("www.acme.org")
    assert not fg.SENSITIVE.search("status.acme.org")


def test_resolves_returns_true_and_sets_a_timeout(monkeypatch):
    timeouts = []

    def fake_timeout(value):
        timeouts.append(value)

    monkeypatch.setattr(fg.socket, "setdefaulttimeout", fake_timeout)
    monkeypatch.setattr(fg.socket, "getaddrinfo", lambda host, port: [("af", "sock")])

    assert fg._resolves("acme.org") is True
    assert timeouts == [3]


def test_resolves_returns_false_on_a_dns_failure(monkeypatch):
    monkeypatch.setattr(fg.socket, "setdefaulttimeout", lambda _v: None)

    def broken(host, port):
        raise fg.socket.gaierror("nxdomain")

    monkeypatch.setattr(fg.socket, "getaddrinfo", broken)

    assert fg._resolves("dead.acme.org") is False


def test_query_graph_rejects_an_empty_node_type():
    assert fg.query_graph("sketch-1", "") == {
        "error": "node_type is required, e.g. domain, ip, finding, email, website, cve"
    }


def test_query_graph_sanitises_the_label_and_clamps_the_limit(monkeypatch):
    captured = []

    def fake_q(cypher, **params):
        captured.append((cypher, params))
        return [{"node": "acme.org", "links": 2}]

    monkeypatch.setattr(fg, "_q", fake_q)

    result = fg.query_graph("sketch-1", "Do-main!1", contains="acme", limit=999)

    assert result["node_type"] == "domain"
    assert result["count"] == 1
    assert "MATCH (n:domain {sketch_id:$s})" in captured[0][0]
    assert "LIMIT 200" in captured[0][0]
    assert captured[0][1] == {"s": "sketch-1", "c": "acme"}


def test_query_graph_clamps_a_negative_limit_to_one(monkeypatch):
    captured = []
    monkeypatch.setattr(fg, "_q", lambda cypher, **params: captured.append(cypher) or [])

    fg.query_graph("sketch-1", "ip", limit=-5)

    assert "LIMIT 1" in captured[0]


def test_query_graph_treats_zero_as_the_default(monkeypatch):
    captured = []
    monkeypatch.setattr(fg, "_q", lambda cypher, **params: captured.append(cypher) or [])

    fg.query_graph("sketch-1", "ip", limit=0)

    assert "LIMIT 50" in captured[0]


def _fake_q_factory():
    counts = [{"t": "Domain", "c": 3}, {"t": "Ip", "c": 2}]
    rels = [{"t": "RESOLVES_TO", "c": 2}]
    domains = [{"n": "acme.org"}, {"n": "dev.acme.org"}, {"n": "dead.acme.org"}]
    findings = [
        {"label": "[critical] dev.acme.org TLS issue", "severity": None, "title": None, "component": None},
        {"label": "[high] dead.acme.org header missing", "severity": None, "title": None, "component": None},
        {"label": "[low] informational note", "severity": None, "title": None, "component": None},
        {"label": "untagged note", "severity": None, "title": None, "component": None},
    ]

    def fake_q(cypher, **params):
        if "nodeType AS t" in cypher:
            return counts
        if "type(r) AS t" in cypher:
            return rels
        if "MATCH (n:domain " in cypher:
            return domains
        if "MATCH (n:finding " in cypher:
            return findings
        match = re.search(r"MATCH \(n:(\w+)", cypher)
        return [{"n": f"{match.group(1)}-one"}] if match else []

    return fake_q


def test_summarize_sketch_builds_counts_live_hosts_and_findings(monkeypatch):
    monkeypatch.setattr(fg, "_q", _fake_q_factory())
    monkeypatch.setattr(fg, "_resolves", lambda host: host != "dead.acme.org")

    summary = fg.summarize_sketch("sketch-1")

    assert summary["node_counts"] == {"Domain": 3, "Ip": 2}
    assert summary["relationship_counts"] == {"RESOLVES_TO": 2}
    assert summary["domains"] == {
        "total": 3,
        "checked_for_dns": 3,
        "resolve_today": 2,
        "do_not_resolve": 1,
        "sensitive_looking_live_hosts": ["dev.acme.org"],
    }
    assert summary["findings"]["by_severity"] == {
        "critical": 1,
        "high": 1,
        "low": 1,
        "info": 1,
    }
    top = summary["findings"]["top"]
    assert top[0] == "[critical] dev.acme.org TLS issue"
    assert "[high] dead.acme.org header missing" not in top
    assert len(top) == 3
    assert summary["emails"] == ["email-one"]
    assert summary["ips"] == ["ip-one"]
    assert "do not resolve" in summary["note"]


def test_summarize_sketch_limits_dns_checks(monkeypatch):
    monkeypatch.setattr(fg, "_q", _fake_q_factory())
    checked = []
    monkeypatch.setattr(fg, "_resolves", lambda host: checked.append(host) or True)

    summary = fg.summarize_sketch("sketch-1", max_resolve=1)

    assert len(checked) == 1
    assert summary["domains"]["checked_for_dns"] == 1
    assert summary["domains"]["do_not_resolve"] == 0


def test_q_delegates_to_the_neo4j_singleton(monkeypatch):
    recorded = []

    class FakeConnection:
        def query(self, cypher, params):
            recorded.append((cypher, params))
            return [{"ok": 1}]

    monkeypatch.setattr(
        fg.Neo4jConnection, "get_instance", classmethod(lambda cls: FakeConnection())
    )

    assert fg._q("RETURN $x", x=1) == [{"ok": 1}]
    assert recorded == [("RETURN $x", {"x": 1})]
