"""XposedOrNot domain-breach enricher, all mocked against the documented response shapes."""

import asyncio
from typing import Any, Dict, List

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.domain.to_breaches_xposedornot import (
    DomainToBreachesXposedornot,
    breach_of,
    breach_records,
)
from flowsint_types.breach import Breach
from flowsint_types.domain import Domain

# The live response nests the list under ExposedBreaches.breaches_details; the docs also name the
# key `exposedBreaches`. Both shapes are accepted, so a key-casing change does not drop breaches.
WRAPPED_ANSWER: Dict[str, Any] = {
    "Domain": "example.com",
    "ExposedBreaches": {
        "breaches_details": [
            {
                "breach": "Adobe",
                "details": "In October 2013, 153 million Adobe accounts were breached.",
                "domain": "adobe.com",
                "industry": "Technology",
                "logo": "https://example.test/adobe.png",
                "password_risk": "High",
                "xposed_date": "2013-10-04",
                "xposed_data": "Email addresses, Password hints",
                "xposed_records": 152000000,
            }
        ]
    },
}

LIST_ANSWER: Dict[str, Any] = {"exposedBreaches": [{"breach": "Adobe", "domain": "adobe.com"}]}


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
    assert DomainToBreachesXposedornot.name() == "domain_to_breaches_xposedornot"
    assert DomainToBreachesXposedornot.category() == "Domain"
    assert DomainToBreachesXposedornot.key() == "domain"
    assert DomainToBreachesXposedornot.input_schema()["type"] == "Domain"
    assert DomainToBreachesXposedornot.output_schema()["type"] == "Breach"
    assert DomainToBreachesXposedornot.RELATIONSHIP == "HAS_BREACH"


def test_no_api_key_is_declared() -> None:
    assert not any(p["type"] == "vaultSecret" for p in DomainToBreachesXposedornot.get_params_schema())


def test_breach_records_accepts_the_wrapped_shape() -> None:
    records = breach_records(WRAPPED_ANSWER)
    assert len(records) == 1
    assert records[0]["breach"] == "Adobe"


def test_breach_records_accepts_the_list_shape() -> None:
    records = breach_records(LIST_ANSWER)
    assert records == [{"breach": "Adobe", "domain": "adobe.com"}]


def test_breach_records_accepts_a_bare_list() -> None:
    assert breach_records([{"breach": "Adobe"}]) == [{"breach": "Adobe"}]
    assert breach_records({"unexpected": 1}) == []


def test_breach_of_maps_the_fields() -> None:
    record = WRAPPED_ANSWER["ExposedBreaches"]["breaches_details"][0]
    breach = breach_of(record)
    assert breach.name == "Adobe"
    assert breach.domain == "adobe.com"
    assert breach.breachdate == "2013-10-04"
    assert breach.pwncount == 152000000
    assert breach.description == record["details"]
    assert breach.logopath == record["logo"]
    assert breach.source == "XposedOrNot"
    assert breach.industry == "Technology"
    assert breach.password_risk == "High"


def test_a_record_without_a_name_is_skipped() -> None:
    assert breach_of({"details": "no name"}) is None


def test_a_domain_query_maps_to_breaches(make_enricher, monkeypatch) -> None:
    calls = _stub_get(monkeypatch, WRAPPED_ANSWER)

    breaches = _run(make_enricher(DomainToBreachesXposedornot, {}), [Domain(domain="example.com")])

    assert calls[0]["url"] == "https://api.xposedornot.com/v1/breaches"
    assert calls[0]["params"] == {"domain": "example.com"}
    assert [b.name for b in breaches] == ["Adobe"]


def test_the_list_shape_is_parsed_too(make_enricher, monkeypatch) -> None:
    _stub_get(monkeypatch, LIST_ANSWER)

    breaches = _run(make_enricher(DomainToBreachesXposedornot, {}), [Domain(domain="example.com")])

    assert [b.name for b in breaches] == ["Adobe"]


def test_duplicate_breach_names_are_merged(make_enricher, monkeypatch) -> None:
    answer = {"ExposedBreaches": {"breaches_details": WRAPPED_ANSWER["ExposedBreaches"]["breaches_details"] * 2}}
    _stub_get(monkeypatch, answer)

    breaches = _run(make_enricher(DomainToBreachesXposedornot, {}), [Domain(domain="example.com")])

    assert [b.name for b in breaches] == ["Adobe"]


def test_no_breaches_is_empty(make_enricher, monkeypatch) -> None:
    _stub_get(monkeypatch, {"ExposedBreaches": {"breaches_details": []}})

    breaches = _run(make_enricher(DomainToBreachesXposedornot, {}), [Domain(domain="example.com")])

    assert breaches == []


def test_the_breach_label_is_the_name_so_reruns_merge() -> None:
    before = Breach(name="Adobe")
    after = Breach(name="Adobe", pwncount=153000000)

    assert before.nodeLabel == after.nodeLabel == "Adobe"
