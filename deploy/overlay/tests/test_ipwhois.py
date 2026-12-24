"""ipwho.is geolocation enricher, mocked against the documented response."""

import asyncio
from typing import Any, Dict, List

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.ip.to_geo_ipwhois import IpToGeoIpwhois, ip_of
from flowsint_types.ip import Ip

ANSWER: Dict[str, Any] = {
    "ip": "8.8.8.8",
    "success": True,
    "type": "IPv4",
    "continent": "North America",
    "continent_code": "NA",
    "country": "United States",
    "country_code": "US",
    "region": "California",
    "region_code": "CA",
    "city": "Mountain View",
    "latitude": 37.3860517,
    "longitude": -122.0838511,
    "connection": {"asn": 15169, "org": "Google LLC", "isp": "Google LLC", "domain": "google.com"},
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
    assert IpToGeoIpwhois.name() == "ip_to_geo_ipwhois"
    assert IpToGeoIpwhois.category() == "Ip"
    assert IpToGeoIpwhois.key() == "address"
    assert IpToGeoIpwhois.input_schema()["type"] == "Ip"
    assert IpToGeoIpwhois.output_schema()["type"] == "Ip"
    assert IpToGeoIpwhois.RELATIONSHIP == "LOCATED_AT"


def test_no_api_key_is_declared() -> None:
    assert not any(p["type"] == "vaultSecret" for p in IpToGeoIpwhois.get_params_schema())


def test_ip_of_maps_the_geo_fields() -> None:
    ip = ip_of(ANSWER, "8.8.8.8")
    assert ip.address == "8.8.8.8"
    assert ip.latitude == 37.3860517
    assert ip.longitude == -122.0838511
    assert ip.country == "United States"
    assert ip.city == "Mountain View"
    assert ip.isp == "Google LLC"
    assert ip.asn == 15169
    assert ip.source == "ipwho.is"


def test_a_failed_lookup_is_not_an_ip() -> None:
    assert ip_of({"success": False, "message": "Invalid IP address"}, "8.8.8.8") is None


def test_a_missing_connection_block_still_yields_a_country() -> None:
    ip = ip_of({"success": True, "country": "France", "city": "Paris"}, "1.2.3.4")
    assert ip.country == "France"
    assert ip.city == "Paris"
    assert ip.isp is None


def test_an_ip_is_queried_and_enriched(make_enricher, monkeypatch) -> None:
    calls = _stub_get(monkeypatch, ANSWER)

    ips = _run(make_enricher(IpToGeoIpwhois, {}), [Ip(address="8.8.8.8")])

    assert calls[0]["url"] == "https://ipwho.is/8.8.8.8"  # the documented path form, not ?ip=
    assert "params" not in calls[0]
    assert len(ips) == 1
    assert ips[0].country == "United States"
    assert ips[0].city == "Mountain View"
    # the enriched node keeps the input address, so it merges onto the existing node
    assert ips[0].nodeLabel == "8.8.8.8"


def test_a_non_object_answer_fails_the_item(make_enricher, monkeypatch) -> None:
    _stub_get(monkeypatch, ["not", "an", "object"])

    results = asyncio.run(make_enricher(IpToGeoIpwhois, {}).scan([Ip(address="8.8.8.8")]))

    assert results[0]["ok"] is False


def test_the_label_is_the_address_so_reruns_merge() -> None:
    before = Ip(address="8.8.8.8")
    after = Ip(address="8.8.8.8", country="United States", city="Mountain View")

    assert before.nodeLabel == after.nodeLabel == "8.8.8.8"
