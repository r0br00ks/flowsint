"""Unit tests for the DNS-over-HTTPS lookup helper (dns_doh.py). No resolver is contacted."""

import asyncio

from flowsint_enrichers import dns_doh as doh


def install(monkeypatch, payload):
    calls = []

    async def fake_get_json(url, **kwargs):
        calls.append({"url": url, **kwargs})
        return payload

    monkeypatch.setattr(doh.oh, "get_json", fake_get_json)
    return calls


def test_query_maps_known_record_types_and_authenticated_flag(monkeypatch):
    calls = install(
        monkeypatch,
        {
            "AD": True,
            "Answer": [
                {"name": "example.com.", "type": 1, "TTL": 300, "data": "93.184.216.34"},
                {"name": "example.com.", "type": 15, "TTL": 60, "data": "10 mx.example.com."},
                {"name": "example.com.", "type": 999, "TTL": 60, "data": "ignored"},
            ],
        },
    )

    records, authenticated = asyncio.run(doh.query("example.com", "A"))

    assert authenticated is True
    assert records == [
        {"name": "example.com", "type": "A", "ttl": 300, "data": "93.184.216.34"},
        {"name": "example.com", "type": "MX", "ttl": 60, "data": "10 mx.example.com."},
    ]
    assert calls[0]["url"] == doh.DOH
    assert calls[0]["params"] == {"name": "example.com", "type": "A"}
    assert calls[0]["headers"] == {"accept": "application/dns-json"}
    assert calls[0]["timeout"] == 15.0


def test_query_sets_dnssec_flag_only_when_requested(monkeypatch):
    calls = install(monkeypatch, {"Answer": []})

    asyncio.run(doh.query("example.com", "DNSKEY", dnssec=True))
    asyncio.run(doh.query("example.com", "DNSKEY"))

    assert calls[0]["params"]["do"] == "1"
    assert "do" not in calls[1]["params"]


def test_query_handles_missing_answer_section(monkeypatch):
    install(monkeypatch, {})

    records, authenticated = asyncio.run(doh.query("example.com", "TXT"))

    assert records == []
    assert authenticated is False


def test_unquote_txt_joins_quoted_chunks():
    assert doh.unquote_txt('"v=spf1 " "include:_spf.example.com ~all"') == (
        "v=spf1 include:_spf.example.com ~all"
    )
    assert doh.unquote_txt('"single-chunk"') == "single-chunk"


def test_query_status_returns_the_status_and_records(monkeypatch):
    calls = install(
        monkeypatch,
        {"Status": 3, "Answer": [{"name": "example.com.", "type": 1, "TTL": 300, "data": "93.184.216.34"}]},
    )

    status, records = asyncio.run(doh.query_status("example.com", "A"))

    assert status == 3  # NXDOMAIN
    assert records == [{"name": "example.com", "type": "A", "ttl": 300, "data": "93.184.216.34"}]
    assert calls[0]["params"] == {"name": "example.com", "type": "A"}


def test_query_status_defaults_a_missing_status_to_noerror(monkeypatch):
    install(monkeypatch, {"Answer": []})

    status, records = asyncio.run(doh.query_status("example.com", "A"))

    assert status == 0  # NOERROR when the JSON carries no Status
    assert records == []


def test_query_status_surfaces_servfail(monkeypatch):
    install(monkeypatch, {"Status": 2, "Answer": []})

    status, records = asyncio.run(doh.query_status("example.com", "A"))

    assert status == 2  # SERVFAIL: an empty Answer that is NOT a dangling-CNAME signal
    assert records == []


def test_query_keeps_its_return_shape(monkeypatch):
    # Backward-compatible: query still returns (records, authenticated-data flag), no Status.
    install(monkeypatch, {"Status": 3, "AD": True, "Answer": [{"name": "example.com.", "type": 1, "TTL": 300, "data": "93.184.216.34"}]})

    records, authenticated = asyncio.run(doh.query("example.com", "A"))

    assert authenticated is True
    assert records == [{"name": "example.com", "type": "A", "ttl": 300, "data": "93.184.216.34"}]


def test_type_names_cover_the_records_this_overlay_uses():
    assert doh.TYPE_NAMES[48] == "DNSKEY"
    assert doh.TYPE_NAMES[257] == "CAA"
    assert doh.TYPE_NAMES[16] == "TXT"
