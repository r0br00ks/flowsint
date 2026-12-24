"""PeeringDB ASN -> operating-organization enricher, mocked against the /api/net response."""

import asyncio
from typing import Any, Dict, List

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.asn.to_peers_peeringdb import (
    AsnToPeersPeeringdb,
    organization_of,
)
from flowsint_types.asn import ASN
from flowsint_types.organization import Organization

ANSWER: Dict[str, Any] = {
    "meta": {"generated": 1},
    "data": [
        {
            "id": 1,
            "org_id": 2,
            "org_name": "Google LLC",
            "name": "Google",
            "aka": "Google Inc",
            "website": "https://google.com",
            "asn": 15169,
            "info_prefixes4": 100,
            "info_prefixes6": 50,
            "info_traffic": "100+ Gbps",
        }
    ],
}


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
    assert AsnToPeersPeeringdb.name() == "asn_to_peers_peeringdb"
    assert AsnToPeersPeeringdb.category() == "ASN"
    assert AsnToPeersPeeringdb.key() == "asn_str"
    assert AsnToPeersPeeringdb.input_schema()["type"] == "ASN"
    assert AsnToPeersPeeringdb.output_schema()["type"] == "Organization"
    assert AsnToPeersPeeringdb.RELATIONSHIP == "OPERATED_BY"


def test_no_api_key_is_declared() -> None:
    assert not any(p["type"] == "vaultSecret" for p in AsnToPeersPeeringdb.get_params_schema())


def test_organization_of_maps_the_net_record() -> None:
    org = organization_of(ANSWER["data"][0])
    assert org.name == "Google LLC"
    assert org.net_name == "Google"
    assert org.website == "https://google.com"
    assert org.asn == 15169
    assert org.source == "PeeringDB"


def test_a_net_without_an_org_name_is_skipped() -> None:
    assert organization_of({"name": "bare", "org_name": ""}) is None


def test_an_asn_is_queried_by_number(make_enricher, monkeypatch) -> None:
    calls = _stub_get(monkeypatch, ANSWER)

    orgs = _run(make_enricher(AsnToPeersPeeringdb, {}), [ASN(asn_str="AS15169")])

    assert calls[0]["url"] == "https://www.peeringdb.com/api/net"
    assert calls[0]["params"] == {"asn": 15169}
    assert [o.name for o in orgs] == ["Google LLC"]


def test_duplicate_orgs_are_merged(make_enricher, monkeypatch) -> None:
    _stub_get(monkeypatch, {"data": ANSWER["data"] + ANSWER["data"]})

    orgs = _run(make_enricher(AsnToPeersPeeringdb, {}), [ASN(asn_str="AS15169")])

    assert [o.name for o in orgs] == ["Google LLC"]


def test_a_non_net_answer_fails_the_item(make_enricher, monkeypatch) -> None:
    _stub_get(monkeypatch, {"error": "nope"})

    results = asyncio.run(make_enricher(AsnToPeersPeeringdb, {}).scan([ASN(asn_str="AS15169")]))

    assert results[0]["ok"] is False


def test_the_org_label_is_the_name_so_reruns_merge() -> None:
    before = Organization(name="Google LLC")
    after = Organization(name="Google LLC", website="https://google.com")

    assert before.nodeLabel == after.nodeLabel == "Google LLC"
