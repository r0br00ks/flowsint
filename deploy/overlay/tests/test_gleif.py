"""GLEIF LEI search enricher: organization name to legal entity records, all mocked against the documented payloads."""

import asyncio
from typing import Any, Dict, List

import pytest

from conftest import SilentLogger
from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.organization.to_legal_entities_gleif import OrganizationToLegalEntitiesGleif
from flowsint_types.legal_entity import LegalEntity
from flowsint_types.organization import Organization

# Mirrors the official GLEIF API v1 `lei-records` response shape (https://api.gleif.org/docs). The
# field names are the real ones: `entity.registeredAt` (object whose `id` is the registration
# authority) and `entity.registeredAs` (the registration number). The test asserts the mapped
# values, so if the enricher ever reads a different field name it will silently drop the data and
# this test will catch it.
GLEIF_ANSWER: Dict[str, Any] = {
    "data": [
        {
            "type": "lei-records",
            "id": "529900W18LQJJN6SJ336",
            "attributes": {
                "lei": "529900W18LQJJN6SJ336",
                "entity": {
                    "legalName": {"name": "SAP SE", "language": "en"},
                    "otherNames": [{"name": "SAP AG", "type": "PREVIOUS_LEGAL_NAME"}],
                    "transliteratedOtherNames": [],
                    "legalAddress": {"language": "en", "addressLines": ["Dietmar-Hopp-Allee 16"], "city": "Walldorf", "region": "DE-BW", "postalCode": "69190", "country": "DE"},
                    "headquartersAddress": {"language": "en", "addressLines": ["Dietmar-Hopp-Allee 16"], "city": "Walldorf", "region": "DE-BW", "postalCode": "69190", "country": "DE"},
                    "registeredAt": {"id": "RA000428", "other": None},
                    "registeredAs": "HRB 719915",
                    "jurisdiction": "DE",
                    "category": None,
                    "legalForm": {"id": "KGG8", "other": "SE"},
                    "associatedEntity": {"lei": None, "name": None},
                    "status": "ACTIVE",
                    "expiration": {"date": None, "reason": None},
                    "successorEntity": {"lei": None, "name": None},
                    "otherAddresses": [],
                },
                "registration": {
                    "initialRegistrationDate": "2012-06-06T00:00:00Z",
                    "lastUpdateDate": "2024-01-01T00:00:00Z",
                    "nextRenewalDate": "2025-01-01T00:00:00Z",
                    "status": "ISSUED",
                    "managingLou": "529900T8BM49AURSDO55",
                    "corroborationLevel": "FULLY_CORROBORATED",
                    "validatedAt": {"id": "RA000428", "other": None},
                    "validatedAs": "HRB 719915",
                },
            },
            "links": {"self": "https://api.gleif.org/api/v1/lei-records/529900W18LQJJN6SJ336"},
        }
    ],
    "meta": {"pagination": {"total": 1}},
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
def test_metadata() -> None:
    assert OrganizationToLegalEntitiesGleif.name() == "organization_to_legal_entities_gleif"
    assert OrganizationToLegalEntitiesGleif.category() == "Organization"
    assert OrganizationToLegalEntitiesGleif.key() == "name"
    assert OrganizationToLegalEntitiesGleif.input_schema()["type"] == "Organization"
    assert OrganizationToLegalEntitiesGleif.output_schema()["type"] == "LegalEntity"
    assert OrganizationToLegalEntitiesGleif.RELATIONSHIP == "HAS_LEI"


def test_no_api_key_is_declared() -> None:
    assert not any(p["type"] == "vaultSecret" for p in OrganizationToLegalEntitiesGleif.get_params_schema())


# --- fetch ------------------------------------------------------------------------------
def test_the_search_matches_the_legal_name(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _stub_get(monkeypatch, GLEIF_ANSWER)

    asyncio.run(make_enricher(OrganizationToLegalEntitiesGleif, {}).scan([Organization(name="SAP SE")]))

    assert calls[0]["url"] == "https://api.gleif.org/api/v1/lei-records"
    assert calls[0]["params"] == {"filter[entity.legalName]": "SAP SE", "page[size]": "5", "page[number]": "1"}


def test_fulltext_matching_can_be_selected(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _stub_get(monkeypatch, GLEIF_ANSWER)

    asyncio.run(make_enricher(OrganizationToLegalEntitiesGleif, {"search_field": "fulltext"}).scan([Organization(name="SAP SE")]))

    assert "filter[fulltext]" in calls[0]["params"]


def test_an_unnamed_organization_is_refused_before_any_request(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _stub_get(monkeypatch, GLEIF_ANSWER)

    results = asyncio.run(make_enricher(OrganizationToLegalEntitiesGleif, {}).scan([Organization(name="")]))

    assert results[0]["ok"] is False
    assert calls == []


def test_an_answer_that_is_not_a_records_response_fails_the_item(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_get(monkeypatch, {"error": "not found"})

    results = asyncio.run(make_enricher(OrganizationToLegalEntitiesGleif, {}).scan([Organization(name="SAP SE")]))

    assert results[0]["ok"] is False


# --- build ------------------------------------------------------------------------------
def test_a_record_becomes_a_legal_entity(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_get(monkeypatch, GLEIF_ANSWER)

    entities = _run(make_enricher(OrganizationToLegalEntitiesGleif, {}), [Organization(name="SAP SE")])

    assert len(entities) == 1
    entity = entities[0]
    assert entity.lei == "529900W18LQJJN6SJ336"
    assert entity.legal_name == "SAP SE"
    assert entity.other_names == ["SAP AG"]
    assert entity.jurisdiction == "DE"
    assert entity.legal_form == "KGG8, SE"
    assert entity.entity_status == "ACTIVE"
    assert entity.registration_status == "ISSUED"
    assert entity.registered_as == "HRB 719915"
    assert entity.registration_authority == "RA000428"
    assert entity.country == "DE"
    assert entity.legal_address == "Dietmar-Hopp-Allee 16, Walldorf, DE-BW, 69190, DE"
    assert entity.managing_lou == "529900T8BM49AURSDO55"
    assert entity.source == "GLEIF"
    assert entity.url == "https://api.gleif.org/api/v1/lei-records/529900W18LQJJN6SJ336"


def test_a_record_without_a_lei_is_skipped(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    answer = {"data": [{"type": "lei-records", "attributes": {"entity": {"legalName": {"name": "No Lei"}}}}], "meta": {"pagination": {"total": 1}}}
    _stub_get(monkeypatch, answer)

    entities = _run(make_enricher(OrganizationToLegalEntitiesGleif, {}), [Organization(name="No Lei")])

    assert entities == []


def test_duplicate_leis_are_added_once(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    answer = {"data": GLEIF_ANSWER["data"] + GLEIF_ANSWER["data"], "meta": {"pagination": {"total": 2}}}
    _stub_get(monkeypatch, answer)

    entities = _run(make_enricher(OrganizationToLegalEntitiesGleif, {}), [Organization(name="SAP SE")])

    assert [e.lei for e in entities] == ["529900W18LQJJN6SJ336"]


def test_more_matches_than_added_is_reported(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    answer = {**GLEIF_ANSWER, "meta": {"pagination": {"total": 42}}}
    _stub_get(monkeypatch, answer)

    _run(make_enricher(OrganizationToLegalEntitiesGleif, {}), [Organization(name="SAP SE")])

    assert any("42" in str(message) and "raise max_results" in str(message) for _level, _sketch, message in SilentLogger.calls)


# --- label stability --------------------------------------------------------------------
def test_the_label_is_the_lei_not_the_name() -> None:
    # The graph MERGEs on nodeLabel, so the label must be stable when a legal entity is renamed.
    before = LegalEntity(lei="529900W18LQJJN6SJ336", legal_name="SAP SE")
    after = LegalEntity(lei="529900W18LQJJN6SJ336", legal_name="SAP European Company")

    assert before.nodeLabel == after.nodeLabel == "529900W18LQJJN6SJ336"
    assert after.legal_name == "SAP European Company"  # the name is still kept as a property
