"""URLhaus enrichers: host (domain, IP) and single-URL lookups, all mocked against the documented payloads."""

import asyncio
from typing import Any, Dict, List

import pytest

from conftest import SilentLogger
from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.domain.to_findings_urlhaus import DomainToFindingsUrlhaus
from flowsint_enrichers.ip.to_findings_urlhaus import IpToFindingsUrlhaus
from flowsint_enrichers.website.to_findings_urlhaus import WebsiteToFindingsUrlhaus
from flowsint_types.domain import Domain
from flowsint_types.finding import Finding
from flowsint_types.ip import Ip
from flowsint_types.website import Website

KEY = {"URLHAUS_AUTH_KEY": "dummy-key"}

HOST_ANSWER: Dict[str, Any] = {
    "query_status": "ok",
    "urlhaus_reference": "https://urlhaus.abuse.ch/host/vektorex.com/",
    "host": "vektorex.com",
    "firstseen": "2019-01-15 07:09:01 UTC",
    "url_count": "2",
    "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "not listed"},
    "urls": [
        {
            "id": "121316",
            "urlhaus_reference": "https://urlhaus.abuse.ch/url/121316/",
            "url": "http://vektorex.com/source/Z/Order%20839.png",
            "url_status": "offline",
            "date_added": "2019-02-11 06:47:03 UTC",
            "threat": "malware_download",
            "reporter": "abuse_ch",
            "larted": "false",
            "takedown_time_seconds": None,
            "tags": ["exe", "Loki"],
        },
        {
            "id": "121319",
            "urlhaus_reference": "https://urlhaus.abuse.ch/url/121319/",
            "url": "http://vektorex.com/source/Z/5016223.exe",
            "url_status": "online",
            "date_added": "2019-02-11 07:45:05 UTC",
            "threat": "malware_download",
            "reporter": "abuse_ch",
            "larted": "false",
            "takedown_time_seconds": None,
            "tags": ["AZORult", "exe"],
        },
    ],
}

URL_ANSWER: Dict[str, Any] = {
    "query_status": "ok",
    "id": "105821",
    "urlhaus_reference": "https://urlhaus.abuse.ch/url/105821/",
    "url": "http://sskymedia.com/VMYB-ht_JAQo-gi/INV/99401FORPO/20673114777/US/Outstanding-Invoices/",
    "url_status": "online",
    "host": "sskymedia.com",
    "date_added": "2019-01-19 01:33:26 UTC",
    "last_online": None,
    "threat": "malware_download",
    "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "listed"},
    "reporter": "Cryptolaemus1",
    "larted": "true",
    "takedown_time_seconds": None,
    "tags": ["emotet", "epoch2", "heodo"],
    "payloads": [{"firstseen": "2019-01-19", "filename": "5616769081079106.doc", "file_type": "doc", "signature": None}],
}


def _stub_post(monkeypatch: pytest.MonkeyPatch, answer: Any) -> List[Dict[str, Any]]:
    """Answers every POST with `answer` and records the calls."""
    calls: List[Dict[str, Any]] = []

    async def _post_json(url: str, **kwargs: Any) -> Any:
        calls.append({"url": url, **kwargs})
        return answer

    monkeypatch.setattr(oh, "post_json", _post_json)
    return calls


def _run(enricher: Any, items: List[Any]) -> List[Any]:
    results = asyncio.run(enricher.scan(items))
    return enricher.postprocess(results, items)


# --- metadata ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "cls, name, category, key, input_type",
    [
        (DomainToFindingsUrlhaus, "domain_to_findings_urlhaus", "Domain", "domain", "Domain"),
        (IpToFindingsUrlhaus, "ip_to_findings_urlhaus", "Ip", "address", "Ip"),
        (WebsiteToFindingsUrlhaus, "website_to_findings_urlhaus", "Website", "url", "Website"),
    ],
)
def test_metadata(cls: Any, name: str, category: str, key: str, input_type: str) -> None:
    assert cls.name() == name
    assert cls.category() == category
    assert cls.key() == key
    assert cls.input_schema()["type"] == input_type
    assert cls.output_schema()["type"] == "Finding"
    assert cls.RELATIONSHIP == "HAS_FINDING"


def test_the_auth_key_is_declared_required() -> None:
    schema = {p["name"]: p for p in DomainToFindingsUrlhaus.get_params_schema()}
    assert schema["URLHAUS_AUTH_KEY"]["type"] == "vaultSecret"
    assert schema["URLHAUS_AUTH_KEY"]["required"] is True


# --- fetch ------------------------------------------------------------------------------
def test_a_domain_query_posts_the_host_field(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _stub_post(monkeypatch, HOST_ANSWER)
    enricher = make_enricher(DomainToFindingsUrlhaus, KEY)

    asyncio.run(enricher.scan([Domain(domain="Vektorex.com")]))

    assert calls[0]["url"] == "https://urlhaus-api.abuse.ch/v1/host/"
    assert calls[0]["data"] == {"host": "vektorex.com"}
    assert calls[0]["headers"] == {"Auth-Key": "dummy-key"}
    assert calls[0]["follow_redirects"] is False  # the Auth-Key must not be forwarded on a redirect


def test_a_url_query_posts_the_url_field(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _stub_post(monkeypatch, URL_ANSWER)
    enricher = make_enricher(WebsiteToFindingsUrlhaus, KEY)

    asyncio.run(enricher.scan([Website(url="http://sskymedia.com/VMYB-ht_JAQo-gi/INV/99401FORPO/20673114777/US/Outstanding-Invoices/")]))

    assert calls[0]["url"] == "https://urlhaus-api.abuse.ch/v1/url/"
    assert calls[0]["data"]["url"].startswith("http://sskymedia.com/")


def test_without_a_key_nothing_is_sent(make_enricher: Any) -> None:
    enricher = make_enricher(DomainToFindingsUrlhaus, {})

    results = asyncio.run(enricher.scan([Domain(domain="vektorex.com")]))

    assert results[0]["ok"] is False
    logged = " ".join(str(message) for _level, _sketch, message in SilentLogger.calls)
    assert "URLHAUS_AUTH_KEY" in logged
    assert "osint_http" not in logged  # the blocked stub was never reached


def test_no_results_is_not_an_error(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_post(monkeypatch, {"query_status": "no_results"})
    enricher = make_enricher(DomainToFindingsUrlhaus, KEY)

    findings = _run(enricher, [Domain(domain="example.com")])

    assert findings == []


def test_the_documented_status_typo_is_tolerated(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    answer = {**HOST_ANSWER, "query_staus": "ok"}
    answer.pop("query_status")
    _stub_post(monkeypatch, answer)
    enricher = make_enricher(DomainToFindingsUrlhaus, KEY)

    findings = _run(enricher, [Domain(domain="vektorex.com")])

    assert len(findings) == 2


def test_an_error_status_fails_only_that_item(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_post(monkeypatch, {"query_status": "invalid_host"})
    enricher = make_enricher(DomainToFindingsUrlhaus, KEY)

    results = asyncio.run(enricher.scan([Domain(domain="vektorex.com")]))

    assert results[0]["ok"] is False
    assert "invalid_host" in " ".join(str(m) for _l, _s, m in SilentLogger.calls)


# --- build ------------------------------------------------------------------------------
def test_online_urls_come_first_and_become_findings(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_post(monkeypatch, HOST_ANSWER)
    enricher = make_enricher(DomainToFindingsUrlhaus, KEY)

    findings = _run(enricher, [Domain(domain="vektorex.com")])

    assert [f.finding_id for f in findings] == ["urlhaus-121319", "urlhaus-121316"]
    online, offline = findings
    assert online.severity == "High" and online.status == "Active"
    assert offline.severity == "Medium" and offline.status == "Offline"
    assert online.component == "vektorex.com"
    assert online.source == "URLhaus (abuse.ch)"
    assert online.url == "https://urlhaus.abuse.ch/url/121319/"
    assert online.malware_url == "http://vektorex.com/source/Z/5016223.exe"
    assert online.tags == ["AZORult", "exe"]
    assert online.threat == "malware_download"
    assert online.spamhaus_dbl == "abused_legit_malware"
    assert online.phishing is False
    assert "Malware URL (online)" in online.title


def test_spamhaus_dbl_phishing_makes_a_phishing_finding(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    answer = {**HOST_ANSWER, "blacklists": {"spamhaus_dbl": "phishing_domain", "surbl": "listed"}}
    _stub_post(monkeypatch, answer)
    enricher = make_enricher(DomainToFindingsUrlhaus, KEY)

    findings = _run(enricher, [Domain(domain="vektorex.com")])

    assert findings[0].phishing is True
    assert findings[0].title.startswith("Phishing URL")
    assert findings[0].severity == "High"  # phishing outranks an offline URL


def test_a_url_record_uses_its_own_blacklists(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_post(monkeypatch, URL_ANSWER)
    enricher = make_enricher(WebsiteToFindingsUrlhaus, KEY)

    findings = _run(enricher, [Website(url="http://sskymedia.com/VMYB-ht_JAQo-gi/INV/99401FORPO/20673114777/US/Outstanding-Invoices/")])

    assert len(findings) == 1
    assert findings[0].finding_id == "urlhaus-105821"
    assert findings[0].surbl == "listed"
    assert findings[0].reporter == "Cryptolaemus1"


def test_max_results_caps_the_findings_and_says_so(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_post(monkeypatch, HOST_ANSWER)
    enricher = make_enricher(DomainToFindingsUrlhaus, {**KEY, "max_results": "1"})

    findings = _run(enricher, [Domain(domain="vektorex.com")])

    assert [f.finding_id for f in findings] == ["urlhaus-121319"]
    assert any("raise max_results" in str(message) for _level, _sketch, message in SilentLogger.calls)


def test_duplicate_entries_are_added_once(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_post(monkeypatch, {**HOST_ANSWER, "urls": HOST_ANSWER["urls"] + HOST_ANSWER["urls"]})
    enricher = make_enricher(DomainToFindingsUrlhaus, KEY)

    findings = _run(enricher, [Domain(domain="vektorex.com")])

    assert len(findings) == 2


def test_an_ip_is_queried_as_a_host(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _stub_post(monkeypatch, {"query_status": "no_results"})
    enricher = make_enricher(IpToFindingsUrlhaus, KEY)

    asyncio.run(enricher.scan([Ip(address="45.61.49.78")]))

    assert calls[0]["data"] == {"host": "45.61.49.78"}


# --- label stability --------------------------------------------------------------------
def test_the_finding_label_is_the_stable_id() -> None:
    # The graph MERGEs on nodeLabel, so the label must survive a URL going offline / being re-triaged.
    online = Finding(finding_id="urlhaus-121319", title="Malware URL (online): http://x/y.exe", severity="High", status="Active")
    offline = Finding(finding_id="urlhaus-121319", title="Malware URL (offline): http://x/y.exe", severity="Medium", status="Offline")

    assert online.nodeLabel == offline.nodeLabel == "urlhaus-121319"


def test_rerunning_after_a_takedown_keeps_the_same_label(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    # Same host, same URLhaus record, but the URL has since gone offline: the finding_id is unchanged,
    # so a re-run must map back to the same node instead of creating a second one.
    _stub_post(monkeypatch, HOST_ANSWER)
    enricher = make_enricher(DomainToFindingsUrlhaus, KEY)
    online = _run(enricher, [Domain(domain="vektorex.com")])

    taken_down = {
        **HOST_ANSWER,
        "urls": [
            {**u, "url_status": "offline"} for u in HOST_ANSWER["urls"]
        ],
    }
    _stub_post(monkeypatch, taken_down)
    offline = _run(make_enricher(DomainToFindingsUrlhaus, KEY), [Domain(domain="vektorex.com")])

    by_id = {f.finding_id: f.nodeLabel for f in online}
    for f in offline:
        assert by_id[f.finding_id] == f.nodeLabel
