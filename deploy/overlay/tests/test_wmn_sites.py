"""username_to_wmn_sites: hit truth table, unknown-on-429, cache expiry, caps, active gate, stable labels."""

import asyncio
import json
import time
from typing import Any, Dict, List

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.social.to_wmn_sites import (
    CACHE_TTL,
    UsernameToWmnSites,
    _cache_files,
    check_site,
    is_adult,
    is_hit,
    load_sites,
    parse_sites,
    read_cache,
    substitute,
    validate_uri_check,
    write_cache,
)
from flowsint_types.username import Username


class FakeResp:
    def __init__(self, status_code: int = 200, payload: Any = None, text: str = ""):
        self.status_code = status_code
        self.text = text if payload is None else json.dumps(payload)
        self._payload = payload

    def json(self) -> Any:
        return self._payload


def _stub_get(monkeypatch, fn):
    calls: List[Dict[str, Any]] = []

    async def _get(url, **kw):
        calls.append({"url": url, **kw})
        return fn(url, kw)

    monkeypatch.setattr(oh, "get", _get)
    return calls


def _run(enricher, items):
    results = asyncio.run(enricher.scan(items))
    return enricher.postprocess(results, items)


# ---- metadata / active gate ----------------------------------------------
def test_metadata_and_active_gate() -> None:
    assert UsernameToWmnSites.name() == "username_to_wmn_sites"
    assert UsernameToWmnSites.category() == "Username"
    assert UsernameToWmnSites.key() == "value"
    names = [p["name"] for p in UsernameToWmnSites.get_params_schema()]
    assert names[0] == "authorized"  # the active gate is declared, exactly like other active enrichers


def test_not_authorized_makes_no_request(make_enricher, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    write_cache(json.dumps({"sites": [{"name": "X", "uri_check": "https://x.example/{account}", "e_code": 200, "valid": True}]}))
    calls = _stub_get(monkeypatch, lambda url, kw: FakeResp())

    out = _run(make_enricher(UsernameToWmnSites, {}), [Username(value="octocat")])

    assert out == []
    assert calls == []


# ---- hit logic truth table ------------------------------------------------
def test_hit_truth_table() -> None:
    site = {"name": "Ex", "uri_check": "https://ex/{account}", "e_code": 200, "e_string": "exists", "m_string": "gone"}
    # status matches, e_string present, m_string absent -> hit
    assert is_hit(200, "hello exists world", site) is True
    # e_code does not match
    assert is_hit(404, "hello exists world", site) is False
    # e_string missing from body
    assert is_hit(200, "hello world", site) is False
    # m_string present in body
    assert is_hit(200, "hello exists gone", site) is False


def test_hit_without_strings() -> None:
    only_code = {"name": "C", "uri_check": "https://c/{account}", "e_code": 200}
    assert is_hit(200, "", only_code) is True
    assert is_hit(404, "", only_code) is False
    # e_code missing entirely -> never a hit
    no_code = {"name": "N", "uri_check": "https://n/{account}"}
    assert is_hit(200, "", no_code) is False


def test_429_is_unknown_not_a_hit(monkeypatch) -> None:
    site = {"name": "X", "uri_check": "https://x.example/{account}", "e_code": 200, "valid": True}

    async def _get(url, **kw):
        raise oh.SourceError("HTTP 429")

    monkeypatch.setattr(oh, "get", _get)

    status, _, _ = asyncio.run(check_site(site, "octocat", asyncio.Semaphore(1)))
    assert status == "unknown"


# ---- parsing / filtering --------------------------------------------------
def test_parse_sites_skips_invalid_and_adult() -> None:
    raw = json.dumps({"sites": [
        {"name": "Good", "uri_check": "https://good/{account}", "e_code": 200, "valid": True},
        {"name": "BadValid", "uri_check": "https://bad/{account}", "e_code": 200, "valid": False},
        {"name": "Adult", "uri_check": "https://a/{account}", "e_code": 200, "valid": True, "cat": "adult"},
        {"name": "XXX", "uri_check": "https://x/{account}", "e_code": 200, "valid": True, "cat": "xxx-porn"},
        {"name": "NoUri", "e_code": 200, "valid": True},
    ]})
    sites, dropped = parse_sites(raw)
    assert [s["name"] for s in sites] == ["Good"]
    assert dropped == 0


def test_parse_sites_can_include_adult() -> None:
    raw = json.dumps({"sites": [
        {"name": "Adult", "uri_check": "https://a/{account}", "e_code": 200, "valid": True, "cat": "adult"},
        {"name": "Good", "uri_check": "https://good/{account}", "e_code": 200, "valid": True},
    ]})
    sites, _ = parse_sites(raw, include_adult=True)
    assert [s["name"] for s in sites] == ["Adult", "Good"]


def test_parse_sites_accepts_a_bare_list() -> None:
    raw = json.dumps([{"name": "L", "uri_check": "https://l/{account}", "e_code": 200, "valid": True}])
    sites, _ = parse_sites(raw)
    assert [s["name"] for s in sites] == ["L"]


def test_parse_sites_rejects_malformed_json() -> None:
    import pytest
    with pytest.raises(oh.SourceError, match="not valid JSON"):
        parse_sites("not json {")


def test_substitute_encodes_account() -> None:
    assert substitute("https://x.example/{account}", "octocat") == "https://x.example/octocat"


def test_is_adult() -> None:
    assert is_adult("adult") is True
    assert is_adult("XXX-Porn") is True
    assert is_adult("xx NSFW xx") is True
    assert is_adult("coding") is False
    assert is_adult(None) is False


# ---- cache ----------------------------------------------------------------
def test_cache_write_read_and_expiry(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    write_cache("hello")
    assert read_cache() == "hello"
    # fresh within TTL, gone after
    assert read_cache(now=time.time() + CACHE_TTL - 10) == "hello"
    assert read_cache(now=time.time() + CACHE_TTL + 10) is None


def test_cache_missing_is_none(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path / "does-not-exist"))
    assert read_cache() is None


def test_load_sites_uses_fresh_cache_without_network(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    write_cache(json.dumps({"sites": [{"name": "A", "uri_check": "https://a/{account}", "e_code": 200, "valid": True}]}))
    calls = _stub_get(monkeypatch, lambda url, kw: FakeResp())

    sites, _ = asyncio.run(load_sites())

    assert [s["name"] for s in sites] == ["A"]
    assert calls == []  # served from cache, no HTTP


def test_load_sites_refetches_when_stale(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    write_cache(json.dumps({"sites": [{"name": "Old", "uri_check": "https://old/{account}", "e_code": 200, "valid": True}]}))
    data_path, ts_path = _cache_files()
    ts_path.write_text(str(time.time() - CACHE_TTL - 100))  # backdate
    calls = _stub_get(monkeypatch, lambda url, kw: FakeResp(payload={"sites": [{"name": "New", "uri_check": "https://new/{account}", "e_code": 200, "valid": True}]}))

    sites, _ = asyncio.run(load_sites())

    assert [s["name"] for s in sites] == ["New"]
    assert len(calls) == 1  # one fetch for the stale list
    assert "wmn-data.json" in calls[0]["url"]


# ---- caps / integration ---------------------------------------------------
def _seed(monkeypatch, tmp_path, n_sites: int) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    sites = [{"name": f"S{i}", "uri_check": f"https://s{i}.example/{{account}}", "e_code": 200, "valid": True} for i in range(n_sites)]
    write_cache(json.dumps({"sites": sites}))


def test_max_sites_caps_the_number_of_checks(make_enricher, monkeypatch, tmp_path) -> None:
    _seed(monkeypatch, tmp_path, 20)
    calls = _stub_get(monkeypatch, lambda url, kw: FakeResp())

    out = _run(make_enricher(UsernameToWmnSites, {"authorized": "yes", "max_sites": "5"}), [Username(value="octocat")])

    assert len(calls) == 5  # only 5 sites checked, the list itself came from cache
    assert len(out) == 5


def test_hit_emits_stable_label_and_confidence(make_enricher, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    write_cache(json.dumps({"sites": [{"name": "Twitter", "uri_check": "https://twitter.com/{account}", "e_code": 200, "e_string": "hello", "valid": True}]}))
    _stub_get(monkeypatch, lambda url, kw: FakeResp(text="hello profile"))

    out = _run(make_enricher(UsernameToWmnSites, {"authorized": "yes"}), [Username(value="OctoCat")])

    assert len(out) == 1
    a = out[0]
    assert a.nodeLabel == "twitter:octocat"
    assert a.platform == "Twitter"
    assert a.profile_url == "https://twitter.com/OctoCat"
    assert a.confidence == "exists"
    assert a.site_host == "twitter.com"
    assert a.site_category is None


def test_m_string_present_means_miss(make_enricher, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    write_cache(json.dumps({"sites": [{"name": "X", "uri_check": "https://x/{account}", "e_code": 200, "e_string": "found", "m_string": "not found", "valid": True}]}))
    _stub_get(monkeypatch, lambda url, kw: FakeResp(text="this says not found"))

    out = _run(make_enricher(UsernameToWmnSites, {"authorized": "yes"}), [Username(value="octocat")])

    assert out == []


def test_stable_labels_same_input_twice(make_enricher) -> None:
    h = {"site": {"name": "Twitter", "cat": None}, "url": "https://twitter.com/octocat", "username": "octocat"}
    a = make_enricher(UsernameToWmnSites, {"authorized": "yes"}).build(None, {"hits": [h]})
    b = make_enricher(UsernameToWmnSites, {"authorized": "yes"}).build(None, {"hits": [h]})

    assert a[0].nodeLabel == b[0].nodeLabel == "twitter:octocat"


# ---- uri_check URL validation (F1 SSRF) -----------------------------------
def test_validate_uri_check_rejects_internal_and_unsafe() -> None:
    bad = [
        "http://169.254.169.254/latest/meta-data/{account}",  # cloud metadata (link-local)
        "http://10.0.0.1/{account}",  # private
        "http://127.0.0.1/{account}",  # loopback
        "http://192.168.1.1/{account}",  # private
        "http://[::1]/{account}",  # loopback v6
        "http://[fd00::1]/{account}",  # unique-local v6
        "http://224.0.0.1/{account}",  # multicast
        "http://localhost/{account}",
        "http://foo.local/{account}",
        "http://foo.internal/{account}",
        "http://foo.localdomain/{account}",
        "ftp://example.com/{account}",  # non-http scheme
        "https://user:pass@example.com/{account}",  # userinfo
        "https://{account}.example.com/x",  # {account} in the host
        "https://example.com/{account}/{account}",  # two {account}
        "https://example.com:8080/{account}",  # non-default port
        "https://example.com/#{account}",  # {account} in the fragment
        "https://example.com/",  # no {account}
        "",  # empty
    ]
    for u in bad:
        assert validate_uri_check(u) is False, u
    good = [
        "https://example.com/users/{account}",
        "http://example.com/{account}",
        "https://example.com/u/{account}?ref=x",
        "https://example.com:443/{account}",
        "https://example.com/search?q={account}",
    ]
    for u in good:
        assert validate_uri_check(u) is True, u


def test_parse_sites_counts_dropped_unsafe_entries() -> None:
    raw = json.dumps({"sites": [
        {"name": "Good", "uri_check": "https://good/{account}", "e_code": 200},
        {"name": "Meta", "uri_check": "http://169.254.169.254/{account}", "e_code": 200},
        {"name": "Ftp", "uri_check": "ftp://x/{account}", "e_code": 200},
        {"name": "NoAccount", "uri_check": "https://x/", "e_code": 200},
    ]})
    sites, dropped = parse_sites(raw)
    assert [s["name"] for s in sites] == ["Good"]
    assert dropped == 3


def test_unsafe_entries_are_dropped_not_raised(make_enricher, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    write_cache(json.dumps({"sites": [
        {"name": "Safe", "uri_check": "https://safe.example/{account}", "e_code": 200, "e_string": "yes", "valid": True},
        {"name": "Meta", "uri_check": "http://169.254.169.254/{account}", "e_code": 200, "e_string": "ami", "valid": True},
    ]}))
    calls = _stub_get(monkeypatch, lambda url, kw: FakeResp(text="yes"))

    out = _run(make_enricher(UsernameToWmnSites, {"authorized": "yes"}), [Username(value="octocat")])

    # the unsafe entry was dropped (no raise), only the safe site was checked and hit
    assert len(out) == 1
    assert out[0].platform == "Safe"
    assert all("169.254.169.254" not in c["url"] for c in calls)
    from flowsint_core.core.logger import Logger
    assert any("unsafe uri_check" in str(m) for lvl, _, m in Logger.calls if lvl == "warn")


# ---- redirects are not followed -------------------------------------------
def test_3xx_is_unknown_unless_it_is_the_e_code(monkeypatch) -> None:
    site = {"name": "X", "uri_check": "https://x.example/{account}", "e_code": 200}
    calls: List[Dict[str, Any]] = []

    async def _get(url, **kw):
        calls.append(kw)
        return FakeResp(status_code=302, text="redirecting")

    monkeypatch.setattr(oh, "get", _get)

    status, _, _ = asyncio.run(check_site(site, "octocat", asyncio.Semaphore(1)))
    assert status == "unknown"  # a redirect we did not follow is not a miss
    assert calls[0]["follow_redirects"] is False


def test_3xx_matching_e_code_is_processed(monkeypatch) -> None:
    site = {"name": "X", "uri_check": "https://x.example/{account}", "e_code": 302, "e_string": "ok"}

    async def _get(url, **kw):
        return FakeResp(status_code=302, text="ok present")

    monkeypatch.setattr(oh, "get", _get)

    status, _, _ = asyncio.run(check_site(site, "octocat", asyncio.Semaphore(1)))
    assert status == "hit"


# ---- corrupt cache (F2) ----------------------------------------------------
def test_corrupt_cache_is_deleted_and_refetched(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    write_cache("this is not json {")  # corrupt
    calls = _stub_get(monkeypatch, lambda url, kw: FakeResp(payload={"sites": [{"name": "New", "uri_check": "https://new/{account}", "e_code": 200, "valid": True}]}))

    sites, dropped = asyncio.run(load_sites())

    assert [s["name"] for s in sites] == ["New"]
    assert len(calls) == 1  # refetched exactly once
    assert dropped == 0
    assert "New" in (read_cache() or "")  # cache rewritten with valid data
