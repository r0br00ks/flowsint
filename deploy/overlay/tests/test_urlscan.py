"""urlscan.io public search enrichers: scanned URLs, IPs and server software, all mocked."""

import asyncio
from typing import Any, Dict, List

import pytest

from conftest import SilentLogger
from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.domain.to_urlscan import DomainToUrlscanIps, DomainToUrlscanScans, DomainToUrlscanTechnologies
from flowsint_types.domain import Domain

SEARCH_ANSWER: Dict[str, Any] = {
    "results": [
        {
            "_id": "01a25e52-5a17-7578-a654-46b0750672cf",
            "result": "https://urlscan.io/api/v1/result/01a25e52-5a17-7578-a654-46b0750672cf/",
            "screenshot": "https://urlscan.io/screenshots/01a25e52-5a17-7578-a654-46b0750672cf.png",
            "task": {"visibility": "public", "method": "api", "time": "2026-12-10T05:00:33.300Z", "uuid": "01a25e52-5a17-7578-a654-46b0750672cf", "url": "https://example.com/"},
            "page": {
                "country": "US",
                "ip": "45.223.64.200",
                "title": "Example",
                "url": "https://www.example.com/",
                "domain": "www.example.com",
                "asnname": "INCAPSULA - Incapsula Inc, US",
                "asn": "AS19551",
                "server": "nginx/1.24.0",
                "status": "200",
            },
        },
        {
            "_id": "second",
            "result": "https://urlscan.io/api/v1/result/second/",
            "task": {"visibility": "public", "method": "manual", "time": "2026-12-01T00:00:00.000Z", "uuid": "second", "url": "https://example.com/login", "domain": "example.com"},
            "page": {"ip": "45.223.64.200", "status": "n/a", "url": "https://example.com/login", "domain": "example.com"},
        },
        {
            "_id": "third",
            "task": {"url": "https://example.com/", "uuid": "third"},
            "page": {"ip": "not-an-ip", "url": "https://example.com/"},
        },
    ],
    "total": 3,
    "took": 12,
    "has_more": False,
}


def _stub_get(monkeypatch: pytest.MonkeyPatch, answer: Any) -> List[Dict[str, Any]]:
    calls: List[Dict[str, Any]] = []

    async def _get_json(url: str, **kwargs: Any) -> Any:
        calls.append({"url": url, **kwargs})
        return answer

    monkeypatch.setattr(oh, "get_json", _get_json)
    return calls


def _run(enricher: Any, items: List[Any]) -> List[Any]:
    results = asyncio.run(enricher.scan(items))
    return enricher.postprocess(results, items)


# --- metadata ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "cls, name, output_type, relationship",
    [
        (DomainToUrlscanScans, "domain_to_urlscan_scans", "Website", "HAS_SCANNED_URL"),
        (DomainToUrlscanIps, "domain_to_urlscan_ips", "Ip", "RESOLVES_TO"),
        (DomainToUrlscanTechnologies, "domain_to_urlscan_technologies", "Technology", "RUNS"),
    ],
)
def test_metadata(cls: Any, name: str, output_type: str, relationship: str) -> None:
    assert cls.name() == name
    assert cls.category() == "Domain"
    assert cls.key() == "domain"
    assert cls.input_schema()["type"] == "Domain"
    assert cls.output_schema()["type"] == output_type
    assert cls.RELATIONSHIP == relationship


def test_the_api_key_is_optional(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _stub_get(monkeypatch, SEARCH_ANSWER)

    asyncio.run(make_enricher(DomainToUrlscanScans, {}).scan([Domain(domain="example.com")]))
    asyncio.run(make_enricher(DomainToUrlscanScans, {"URLSCAN_API_KEY": "dummy-key"}).scan([Domain(domain="example.com")]))

    assert calls[0]["headers"] is None
    assert calls[1]["headers"] == {"api-key": "dummy-key"}


# --- fetch ------------------------------------------------------------------------------
def test_the_search_asks_for_the_domain(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _stub_get(monkeypatch, SEARCH_ANSWER)

    asyncio.run(make_enricher(DomainToUrlscanIps, {}).scan([Domain(domain="Example.COM")]))

    assert calls[0]["url"] == "https://urlscan.io/api/v1/search/"
    assert calls[0]["params"] == {"q": "domain:example.com", "size": "20"}
    assert calls[0]["follow_redirects"] is False  # the api-key must not be forwarded on a redirect


def test_the_page_size_is_capped(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _stub_get(monkeypatch, SEARCH_ANSWER)

    asyncio.run(make_enricher(DomainToUrlscanIps, {"max_results": "5000"}).scan([Domain(domain="example.com")]))

    assert calls[0]["params"]["size"] == "100"


def test_a_limited_history_is_reported(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_get(monkeypatch, {**SEARCH_ANSWER, "search_date_limit_days": 30})

    asyncio.run(make_enricher(DomainToUrlscanIps, {}).scan([Domain(domain="example.com")]))

    assert any("30 days" in str(message) for _level, _sketch, message in SilentLogger.calls)


def test_an_answer_that_is_not_a_search_result_fails_the_item(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_get(monkeypatch, {"message": "Not Found"})

    results = asyncio.run(make_enricher(DomainToUrlscanIps, {}).scan([Domain(domain="example.com")]))

    assert results[0]["ok"] is False


# --- build ------------------------------------------------------------------------------
def test_scans_become_websites_with_the_scan_details(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_get(monkeypatch, SEARCH_ANSWER)

    sites = _run(make_enricher(DomainToUrlscanScans, {}), [Domain(domain="example.com")])

    assert [str(s.url) for s in sites] == ["https://www.example.com/", "https://example.com/login", "https://example.com/"]
    first, second, third = sites
    assert first.title == "Example"
    assert first.status_code == 200
    assert first.domain.domain == "www.example.com"
    assert first.scan_uuid == "01a25e52-5a17-7578-a654-46b0750672cf"
    assert first.scan_time == "2026-12-10T05:00:33.300Z"
    assert first.result_url.endswith("/01a25e52-5a17-7578-a654-46b0750672cf/")
    assert first.asn == "AS19551"
    assert first.country == "US"
    assert first.server == "nginx/1.24.0"
    assert second.status_code is None  # urlscan reported no usable status for that scan
    assert second.scan_method == "manual"
    assert third.title is None  # a scan with no title still yields its URL
    assert third.domain is None  # and no domain field to derive one from
    assert third.ip == "not-an-ip"  # recorded verbatim; the IPs enricher is where addresses are validated


def test_ips_are_deduplicated_and_validated(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_get(monkeypatch, SEARCH_ANSWER)

    ips = _run(make_enricher(DomainToUrlscanIps, {}), [Domain(domain="example.com")])

    assert [ip.address for ip in ips] == ["45.223.64.200"]
    assert ips[0].country == "US"
    assert ips[0].isp == "INCAPSULA - Incapsula Inc, US"
    assert ips[0].asn == "AS19551"


def test_technologies_come_from_the_server_header_and_any_technology_list(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    answer = {
        "results": [
            SEARCH_ANSWER["results"][0],
            {"page": {"technologies": [{"name": "React", "version": "18.2.0"}, "jQuery"]}, "content": {"technologies": ["Bootstrap"]}, "task": {}},
        ]
    }
    _stub_get(monkeypatch, answer)

    techs = _run(make_enricher(DomainToUrlscanTechnologies, {}), [Domain(domain="example.com")])

    found = {(t.name, t.version, t.category) for t in techs}
    assert found == {("nginx", "1.24.0", "web-server"), ("React", "18.2.0", None), ("jQuery", None, None), ("Bootstrap", None, None)}
    assert all(t.source == "urlscan.io" for t in techs)


def test_no_scans_means_no_nodes(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_get(monkeypatch, {"results": [], "total": 0})

    assert _run(make_enricher(DomainToUrlscanScans, {}), [Domain(domain="example.com")]) == []
