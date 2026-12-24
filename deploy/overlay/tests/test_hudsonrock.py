"""Hudson Rock infostealer enricher, mocked: counts, no-secrets, stable id, unknown-on-error, active gate."""

import asyncio
from typing import Any, Dict, List

import pytest

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.domain.to_infostealer_hudsonrock import (
    DomainToInfostealerHudsonrock,
    counts_of,
    finding_id_for,
    masked_emails,
    normalize_domain,
)
from flowsint_types.domain import Domain

# A representative Cavalier search-by-domain answer (aggregate counts only, plus a few emails).
ANSWER: Dict[str, Any] = {
    "total_stealers": 42,
    "total_employees": 7,
    "total_users": 120,
    "total_third_party_exposures": 3,
    "emails": ["alice@example.com", "bob@example.com"],
    "employees": [{"password": "SECRET", "email": "alice@example.com"}],
}

ZERO_ANSWER: Dict[str, Any] = {
    "total_stealers": 0, "total_employees": 0, "total_users": 0, "total_third_party_exposures": 0,
}


def _stub(monkeypatch, answer=None, exc=None):
    calls: List[Dict[str, Any]] = []

    async def _get_json(url, **kw):
        calls.append({"url": url, **kw})
        if exc:
            raise exc
        return answer

    monkeypatch.setattr(oh, "get_json", _get_json)
    return calls


def _run(enricher, items):
    results = asyncio.run(enricher.scan(items))
    return enricher.postprocess(results, items)


# ---- metadata / active gate -----------------------------------------------
def test_metadata() -> None:
    assert DomainToInfostealerHudsonrock.name() == "domain_to_infostealer_hudsonrock"
    assert DomainToInfostealerHudsonrock.category() == "Domain"
    assert DomainToInfostealerHudsonrock.key() == "domain"
    assert DomainToInfostealerHudsonrock.input_schema()["type"] == "Domain"
    assert DomainToInfostealerHudsonrock.output_schema()["type"] == "Finding"
    assert DomainToInfostealerHudsonrock.RELATIONSHIP == "HAS_FINDING"


def test_active_gate_is_declared() -> None:
    names = [p["name"] for p in DomainToInfostealerHudsonrock.get_params_schema()]
    assert names[0] == "authorized"


def test_not_authorized_makes_no_request(make_enricher, monkeypatch) -> None:
    calls = _stub(monkeypatch, ANSWER)

    out = _run(make_enricher(DomainToInfostealerHudsonrock, {}), [Domain(domain="example.com")])

    assert out == []
    assert calls == []


# ---- domain validation -----------------------------------------------------
@pytest.mark.parametrize("bad", [
    "http://example.com", "example.com:8080", "user@example.com", "example.com/", "127.0.0.1",
    "2130706433", "0x7f.1", "localhost", "foo..bar", "", "-bad.com", "bad-.com", None, 42,
])
def test_normalize_domain_rejects(bad) -> None:
    assert normalize_domain(bad) is None


@pytest.mark.parametrize("good", [
    ("example.com", "example.com"),
    ("Example.COM", "example.com"),
    ("sub.domain.co.uk", "sub.domain.co.uk"),
    ("xn--p1ai.example.com", "xn--p1ai.example.com"),
])
def test_normalize_domain_accepts(good) -> None:
    raw, expected = good
    assert normalize_domain(raw) == expected


# ---- counts / masking ------------------------------------------------------
def test_counts_of_reads_primary_and_fallback_keys() -> None:
    assert counts_of(ANSWER) == {"employees": 7, "users": 120, "third_party_exposures": 3, "stealers": 42}
    assert counts_of({"stealer_count": 5}) == {"employees": None, "users": None, "third_party_exposures": None, "stealers": 5}


def test_masked_emails_never_echo_the_full_local_part() -> None:
    masked = masked_emails(ANSWER)
    assert masked == ["a***@example.com", "b***@example.com"]
    assert "alice@example.com" not in masked
    assert "bob@example.com" not in masked


def test_masked_emails_ignore_the_raw_exposure_records() -> None:
    # the `employees`/`users` record arrays (which carry passwords) are never read as emails
    assert masked_emails({"employees": [{"email": "x@example.com", "password": "hunter2"}]}) == []


# ---- scan / build ----------------------------------------------------------
def test_exposed_domain_emits_a_stable_finding(make_enricher, monkeypatch) -> None:
    calls = _stub(monkeypatch, ANSWER)

    out = _run(make_enricher(DomainToInfostealerHudsonrock, {"authorized": "yes"}), [Domain(domain="example.com")])

    assert calls[0]["url"].startswith("https://cavalier.hudsonrock.com")
    assert calls[0]["params"] == {"domain": "example.com"}
    assert len(out) == 1
    f = out[0]
    assert f.finding_id == finding_id_for("example.com")
    assert f.finding_id.startswith("hudsonrock-infostealer-")
    assert f.total_stealers == 42
    assert f.employees == 7
    assert f.users == 120
    assert f.third_party_exposures == 3
    assert f.severity == "High"
    assert f.source == "Hudson Rock (Cavalier)"
    assert f.component == "example.com"
    assert f.masked_emails == ["a***@example.com", "b***@example.com"]


def test_finding_id_is_stable_across_runs() -> None:
    assert finding_id_for("example.com") == finding_id_for("example.com")
    assert finding_id_for("example.com") != finding_id_for("other.com")


def test_no_secrets_ever_reach_the_output(make_enricher, monkeypatch) -> None:
    _stub(monkeypatch, ANSWER)
    out = _run(make_enricher(DomainToInfostealerHudsonrock, {"authorized": "yes"}), [Domain(domain="example.com")])
    blob = repr([o.model_dump() for o in out])
    assert "SECRET" not in blob
    assert "hunter2" not in blob
    assert "alice@example.com" not in blob


def test_all_zero_counts_is_clean_no_finding(make_enricher, monkeypatch) -> None:
    _stub(monkeypatch, ZERO_ANSWER)

    out = _run(make_enricher(DomainToInfostealerHudsonrock, {"authorized": "yes"}), [Domain(domain="example.com")])

    assert out == []


def test_non_object_response_is_unknown(make_enricher, monkeypatch) -> None:
    _stub(monkeypatch, ["not", "an", "object"])

    out = _run(make_enricher(DomainToInfostealerHudsonrock, {"authorized": "yes"}), [Domain(domain="example.com")])

    assert out == []


def test_unrecognised_shape_is_unknown_not_clean(make_enricher, monkeypatch) -> None:
    _stub(monkeypatch, {"something": "else"})

    out = _run(make_enricher(DomainToInfostealerHudsonrock, {"authorized": "yes"}), [Domain(domain="example.com")])

    assert out == []


def test_source_error_is_unknown_not_clean(make_enricher, monkeypatch) -> None:
    _stub(monkeypatch, exc=oh.SourceError("HTTP 429"))

    out = _run(make_enricher(DomainToInfostealerHudsonrock, {"authorized": "yes"}), [Domain(domain="example.com")])

    assert out == []


def test_404_is_unknown_not_clean(make_enricher, monkeypatch) -> None:
    _stub(monkeypatch, exc=oh.SourceError("HTTP 404"))

    out = _run(make_enricher(DomainToInfostealerHudsonrock, {"authorized": "yes"}), [Domain(domain="example.com")])

    assert out == []


def test_one_bad_domain_does_not_kill_the_batch(make_enricher, monkeypatch) -> None:
    async def _get_json(url, **kw):
        if "bad..domain" in str(kw.get("params")):
            raise oh.SourceError("HTTP 404")
        return ANSWER

    monkeypatch.setattr(oh, "get_json", _get_json)

    out = _run(
        make_enricher(DomainToInfostealerHudsonrock, {"authorized": "yes"}),
        [Domain(domain="bad..domain"), Domain(domain="example.com")],
    )

    assert len(out) == 1
    assert out[0].component == "example.com"
