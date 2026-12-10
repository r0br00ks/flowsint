"""Unit tests for api/flo_graph.py (Flo's read-only graph tools).

Neo4j is replaced by a fake `_q` and DNS by a fake resolver, so the tests
exercise the summarising logic only.
"""

import importlib.util
import re
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parents[1] / "api" / "flo_graph.py"
_SPEC = importlib.util.spec_from_file_location("flo_graph_under_test", _PATH)
fg = importlib.util.module_from_spec(_SPEC)
assert _SPEC.loader is not None
_SPEC.loader.exec_module(fg)


def test_severity_reads_the_bracketed_tag():
    assert fg._severity("[Critical] TLS issue") == "critical"
    assert fg._severity("  [high] header missing") == "high"
    assert fg._severity("no tag") == "info"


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
        {"n": "[critical] dev.acme.org TLS issue"},
        {"n": "[high] dead.acme.org header missing"},
        {"n": "[low] informational note"},
        {"n": "untagged note"},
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
