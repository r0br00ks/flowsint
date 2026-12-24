"""crt.sh organization -> domains enricher, mocked against the certificate JSON shape."""

import asyncio
from typing import Any, Dict, List

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.organization.to_domains_crtsh_org import (
    OrganizationToDomainsCrtshOrg,
    domains_of,
)
from flowsint_types.organization import Organization

CERT_ANSWER: List[Dict[str, Any]] = [
    {
        "issuer_ca_id": 16418,
        "name_value": "example.com\nwww.example.com\n*.example.com",
        "common_name": "example.com",
    },
    {
        "issuer_ca_id": 16418,
        "name_value": "admin@example.com",
        "common_name": "example.com",
    },
    {
        "issuer_ca_id": 16418,
        "name_value": "shop.example.com",
        "common_name": "shop.example.com",
    },
]


def _stub_get(monkeypatch, answer):
    calls: List[Dict[str, Any]] = []

    async def _get_json(url, **kwargs):
        calls.append({"url": url, **kwargs})
        return answer

    monkeypatch.setattr(oh, "get_json", _get_json)
    return calls


def _run(enricher, items):
    results = asyncio.run(enricher.scan(items))
    return enricher.postprocess(results, items)


def test_metadata() -> None:
    assert OrganizationToDomainsCrtshOrg.name() == "organization_to_domains_crtsh_org"
    assert OrganizationToDomainsCrtshOrg.category() == "Organization"
    assert OrganizationToDomainsCrtshOrg.key() == "name"
    assert OrganizationToDomainsCrtshOrg.input_schema()["type"] == "Organization"
    assert OrganizationToDomainsCrtshOrg.output_schema()["type"] == "Domain"
    assert OrganizationToDomainsCrtshOrg.RELATIONSHIP == "HAS_DOMAIN"


def test_no_api_key_is_declared() -> None:
    assert not any(p["type"] == "vaultSecret" for p in OrganizationToDomainsCrtshOrg.get_params_schema())


def test_domains_of_dedupes_strips_wildcards_and_email() -> None:
    domains = domains_of(CERT_ANSWER, 100)
    # name_value is split on newlines; "*." is stripped; "admin@example.com" keeps only the host;
    # duplicates across name_value/common_name collapse.
    assert domains == ["example.com", "www.example.com", "shop.example.com"]


def test_domains_of_caps_the_result() -> None:
    many = [{"name_value": f"host{i}.example.com"} for i in range(50)]
    assert domains_of(many, 3) == ["host0.example.com", "host1.example.com", "host2.example.com"]


def test_an_org_is_queried_by_name(make_enricher, monkeypatch) -> None:
    calls = _stub_get(monkeypatch, CERT_ANSWER)

    domains = _run(make_enricher(OrganizationToDomainsCrtshOrg, {}), [Organization(name="Example Corp")])

    assert calls[0]["url"] == "https://crt.sh/"
    assert calls[0]["params"] == {"O": "Example Corp", "output": "json"}
    assert "example.com" in [d.domain for d in domains]


def test_an_unnamed_org_is_refused_before_any_request(make_enricher, monkeypatch) -> None:
    calls = _stub_get(monkeypatch, CERT_ANSWER)

    results = asyncio.run(make_enricher(OrganizationToDomainsCrtshOrg, {}).scan([Organization(name="")]))

    assert results[0]["ok"] is False
    assert calls == []


def test_a_non_list_answer_fails_the_item(make_enricher, monkeypatch) -> None:
    _stub_get(monkeypatch, {"error": "not json list"})

    results = asyncio.run(make_enricher(OrganizationToDomainsCrtshOrg, {}).scan([Organization(name="Example Corp")]))

    assert results[0]["ok"] is False


def test_the_domain_label_is_the_name_so_reruns_merge(make_enricher, monkeypatch) -> None:
    _stub_get(monkeypatch, CERT_ANSWER)

    first = _run(make_enricher(OrganizationToDomainsCrtshOrg, {}), [Organization(name="Example Corp")])
    second = _run(make_enricher(OrganizationToDomainsCrtshOrg, {}), [Organization(name="Example Corp")])

    assert [d.domain for d in first] == [d.domain for d in second]
    assert all(d.nodeLabel == d.domain for d in first)
