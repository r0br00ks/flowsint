"""The passive-subdomain enricher's free sources (subdomain.center, RapidDNS) and fault isolation."""

import asyncio
from typing import List

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.domain.to_subdomains_passive import DomainToSubdomainsPassive
from flowsint_types.domain import Domain


class _Text:
    def __init__(self, text: str) -> None:
        self.text = text


RAPIDDNS_HTML = """
<table>
  <tr><th>Subdomain</th><th>Type</th><th>Data</th></tr>
  <tr><td><a href="/sameip/api.example.com">api.example.com</a></td><td>CNAME</td><td>target.example.net</td></tr>
  <tr><td>dev.example.com</td><td>A</td><td>1.2.3.4</td></tr>
  <tr><td>other.com</td><td>A</td><td>5.6.7.8</td></tr>
</table>
"""


def _stub(monkeypatch, json_answers=None, text_answers=None, errors=None):
    json_answers = json_answers or {}
    text_answers = text_answers or {}
    errors = errors or set()
    calls: List[tuple] = []

    async def _get_json(url, **kw):
        calls.append(("json", url, kw))
        if url in errors:
            raise oh.SourceError("boom")
        return json_answers.get(url, [])

    async def _get(url, **kw):
        calls.append(("get", url, kw))
        if url in errors:
            raise oh.SourceError("boom")
        return _Text(text_answers.get(url, ""))

    monkeypatch.setattr(oh, "get_json", _get_json)
    monkeypatch.setattr(oh, "get", _get)
    return calls


def _run(enricher, items):
    results = asyncio.run(enricher.scan(items))
    return enricher.postprocess(results, items)


def test_metadata() -> None:
    assert DomainToSubdomainsPassive.name() == "domain_to_subdomains_passive"
    assert DomainToSubdomainsPassive.category() == "Domain"
    assert DomainToSubdomainsPassive.key() == "domain"
    assert DomainToSubdomainsPassive.input_schema()["type"] == "Domain"
    assert DomainToSubdomainsPassive.output_schema()["type"] == "Domain"
    assert DomainToSubdomainsPassive.RELATIONSHIP == "HAS_SUBDOMAIN"


def test_subdomain_center_list_is_parsed(make_enricher, monkeypatch) -> None:
    calls = _stub(monkeypatch, json_answers={"https://api.subdomain.center/": ["www.example.com", "mail.example.com", "example.com", "other.com"]})

    domains = _run(make_enricher(DomainToSubdomainsPassive, {}), [Domain(domain="example.com")])

    assert [d.domain for d in domains] == ["mail.example.com", "www.example.com"]
    center_calls = [c for c in calls if c[1] == "https://api.subdomain.center/"]
    assert len(center_calls) == 1
    assert center_calls[0][2]["params"] == {"domain": "example.com"}


def test_rapiddns_html_table_is_parsed(make_enricher, monkeypatch) -> None:
    _stub(monkeypatch, text_answers={"https://rapiddns.io/subdomain/example.com": RAPIDDNS_HTML})

    domains = _run(make_enricher(DomainToSubdomainsPassive, {}), [Domain(domain="example.com")])

    assert [d.domain for d in domains] == ["api.example.com", "dev.example.com"]


def test_one_source_failing_does_not_hide_the_others(make_enricher, monkeypatch) -> None:
    # subdomain.center blows up, but CertSpotter still contributes its subdomain.
    _stub(
        monkeypatch,
        json_answers={"https://api.certspotter.com/v1/issuances": [{"dns_names": ["a.example.com"]}]},
        errors={"https://api.subdomain.center/"},
    )

    domains = _run(make_enricher(DomainToSubdomainsPassive, {}), [Domain(domain="example.com")])

    assert [d.domain for d in domains] == ["a.example.com"]


def test_subdomain_center_non_list_answer_fails_only_that_source(make_enricher, monkeypatch) -> None:
    _stub(
        monkeypatch,
        json_answers={"https://api.subdomain.center/": {"error": "nope"}, "https://api.certspotter.com/v1/issuances": [{"dns_names": ["b.example.com"]}]},
    )

    domains = _run(make_enricher(DomainToSubdomainsPassive, {}), [Domain(domain="example.com")])

    assert [d.domain for d in domains] == ["b.example.com"]


def test_duplicate_subdomains_across_sources_are_merged(make_enricher, monkeypatch) -> None:
    _stub(
        monkeypatch,
        json_answers={
            "https://api.subdomain.center/": ["www.example.com"],
            "https://api.certspotter.com/v1/issuances": [{"dns_names": ["www.example.com", "cdn.example.com"]}],
        },
    )

    domains = _run(make_enricher(DomainToSubdomainsPassive, {}), [Domain(domain="example.com")])

    assert [d.domain for d in domains] == ["cdn.example.com", "www.example.com"]


def test_the_label_is_the_domain_so_reruns_merge(make_enricher, monkeypatch) -> None:
    _stub(monkeypatch, json_answers={"https://api.subdomain.center/": ["www.example.com"]})

    first = _run(make_enricher(DomainToSubdomainsPassive, {}), [Domain(domain="example.com")])
    second = _run(make_enricher(DomainToSubdomainsPassive, {}), [Domain(domain="example.com")])

    assert [d.nodeLabel for d in first] == [d.nodeLabel for d in second] == ["www.example.com"]
