"""username_to_wmn_sites: hit truth table, unknown-on-429, cache expiry, caps, active gate, stable labels."""

import asyncio
import json
import time
from typing import Any, Dict, List

import httpx
import pytest

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.social.to_wmn_sites import (
    CACHE_TTL,
    UsernameToWmnSites,
    _cache_files,
    check_site,
    control_account,
    is_adult,
    is_blocked,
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
        {"name": "Good", "uri_check": "https://good.example/{account}", "e_code": 200, "valid": True},
        {"name": "BadValid", "uri_check": "https://bad.example/{account}", "e_code": 200, "valid": False},
        {"name": "Adult", "uri_check": "https://a.example/{account}", "e_code": 200, "valid": True, "cat": "adult"},
        {"name": "XXX", "uri_check": "https://x.example/{account}", "e_code": 200, "valid": True, "cat": "xxx-porn"},
        {"name": "NoUri", "e_code": 200, "valid": True},
    ]})
    sites, dropped = parse_sites(raw)
    assert [s["name"] for s in sites] == ["Good"]
    assert dropped == 0


def test_parse_sites_can_include_adult() -> None:
    raw = json.dumps({"sites": [
        {"name": "Adult", "uri_check": "https://a.example/{account}", "e_code": 200, "valid": True, "cat": "adult"},
        {"name": "Good", "uri_check": "https://good.example/{account}", "e_code": 200, "valid": True},
    ]})
    sites, _ = parse_sites(raw, include_adult=True)
    assert [s["name"] for s in sites] == ["Adult", "Good"]


def test_parse_sites_accepts_a_bare_list() -> None:
    raw = json.dumps([{"name": "L", "uri_check": "https://l.example/{account}", "e_code": 200, "valid": True}])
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
    write_cache(json.dumps({"sites": [{"name": "A", "uri_check": "https://a.example/{account}", "e_code": 200, "valid": True}]}))
    calls = _stub_get(monkeypatch, lambda url, kw: FakeResp())

    sites, _ = asyncio.run(load_sites())

    assert [s["name"] for s in sites] == ["A"]
    assert calls == []  # served from cache, no HTTP


def test_load_sites_refetches_when_stale(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    write_cache(json.dumps({"sites": [{"name": "Old", "uri_check": "https://old.example/{account}", "e_code": 200, "valid": True}]}))
    data_path, ts_path = _cache_files()
    ts_path.write_text(str(time.time() - CACHE_TTL - 100))  # backdate
    calls = _stub_get(monkeypatch, lambda url, kw: FakeResp(payload={"sites": [{"name": "New", "uri_check": "https://new.example/{account}", "e_code": 200, "valid": True}]}))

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
    # real account hits (200, no e_string); the negative-control account ("zq...") misses (404)
    calls = _stub_get(monkeypatch, lambda url, kw: FakeResp(status_code=404) if "zq" in url else FakeResp())

    out = _run(make_enricher(UsernameToWmnSites, {"authorized": "yes", "max_sites": "5"}), [Username(value="octocat")])

    assert len(calls) == 10  # 5 sites checked + 5 negative controls, the list itself came from cache
    assert len(out) == 5


def test_hit_emits_stable_label_and_confidence(make_enricher, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    write_cache(json.dumps({"sites": [{"name": "Twitter", "uri_check": "https://twitter.com/{account}", "e_code": 200, "e_string": "hello", "valid": True}]}))
    _stub_get(monkeypatch, lambda url, kw: FakeResp(text="hello profile") if "zq" not in url else FakeResp(status_code=404))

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
    write_cache(json.dumps({"sites": [{"name": "X", "uri_check": "https://x.example/{account}", "e_code": 200, "e_string": "found", "m_string": "not found", "valid": True}]}))
    _stub_get(monkeypatch, lambda url, kw: FakeResp(text="this says not found"))

    out = _run(make_enricher(UsernameToWmnSites, {"authorized": "yes"}), [Username(value="octocat")])

    assert out == []


def test_stable_labels_same_input_twice(make_enricher) -> None:
    h = {"site": {"name": "Twitter", "cat": None}, "url": "https://twitter.com/octocat", "username": "octocat"}
    a = make_enricher(UsernameToWmnSites, {"authorized": "yes"}).build(None, {"hits": [h]})
    b = make_enricher(UsernameToWmnSites, {"authorized": "yes"}).build(None, {"hits": [h]})

    assert a[0].nodeLabel == b[0].nodeLabel == "twitter:octocat"


# ---- uri_check URL validation (F1 SSRF) -----------------------------------
# A representative table-driven subset of the reviewer's 132 adversarial templates, one case per
# bypass class (dotted/bracketed IP literals, decimal, hex, octal, shorthand, zero, Unicode dots,
# CGNAT, local hostnames, schemes, userinfo, {account} placement, ports).
BAD_URI_CHECKS = [
    # IP literals (IPv4 dotted and IPv6 bracketed) — all rejected outright, even public ones
    "http://127.0.0.1/{account}",
    "http://169.254.169.254/latest/meta-data/{account}",
    "http://10.0.0.1/{account}",
    "http://192.168.1.1/{account}",
    "http://172.16.0.1/{account}",
    "http://[::1]/{account}",
    "http://[::]/{account}",
    "http://[fd00::1]/{account}",
    "http://[fe80::1]/{account}",
    "http://[::ffff:127.0.0.1]/{account}",
    "http://[::127.0.0.1]/{account}",
    "http://224.0.0.1/{account}",
    "http://240.0.0.1/{account}",
    "https://8.8.8.8/{account}",
    # CGNAT / shared address space (100.64.0.0/10), literal and decimal
    "http://100.64.0.1/{account}",
    "http://1681915905/{account}",
    # decimal integer notation
    "http://2130706433/{account}",
    "http://3232235777/{account}",
    "http://2852039166/latest/meta-data/{account}",
    "http://2130706433:80/u?n={account}",
    # hex notation
    "http://0x7f.1/{account}",
    "http://0x7f000001/{account}",
    "http://0x7f.0x0.0x0.0x1/{account}",
    "http://0xA9FEA9FE/latest/meta-data/{account}",
    # octal / shorthand / zero
    "http://0177.0.0.1/{account}",
    "http://127.1/{account}",
    "http://127.0.1/x?u={account}",
    "http://169.254.43518/{account}",
    "http://0/{account}",
    # Unicode dot hosts (U+3002 / U+FF0E / U+FF61) — non-ASCII
    "http://127\u30020\u30020\u30021/{account}",
    "http://127\uff0e0\uff0e0\uff0e1/{account}",
    "http://127\uff610\uff610\uff611/{account}",
    # local / reserved hostnames (any case, with/without trailing dot)
    "http://localhost/{account}",
    "http://LOCALHOST/{account}",
    "http://localhost./{account}",
    "http://foo.local/{account}",
    "http://foo.internal/{account}",
    "http://foo.localdomain/{account}",
    "http://foo.localhost/{account}",
    # non-http scheme
    "ftp://example.com/{account}",
    "file:///etc/passwd/{account}",
    "data:text/plain,{account}",
    # userinfo
    "https://user:pass@example.com/{account}",
    "https://a@127.0.0.1/{account}",
    "https://@127.0.0.1/{account}",
    # {account} placement
    "https://{account}.example.com/x",  # in the host
    "https://example.com/{account}/{account}",  # twice
    "https://example.com/#{account}",  # in the fragment
    "https://example.com/",  # missing
    "",  # empty
    # non-default ports
    "https://example.com:8080/{account}",
    "https://example.com:8443/{account}",
    "https://example.com:0/{account}",
    "https://example.com:65536/{account}",
]

GOOD_URI_CHECKS = [
    "https://example.com/users/{account}",
    "http://example.com/{account}",
    "https://example.com/u/{account}?ref=x",
    "https://example.com:443/{account}",
    "https://example.com/search?q={account}",
    "https://www.example.com/{account}",
    "https://example.com/a/b/{account}",
    "https://example.xn--p1ai/{account}",  # punycode TLD still passes
    "https://example.com/@{account}",  # @ in the path is fine
    "https://example.com/u%20x/{account}",  # percent-encoded path
]


@pytest.mark.parametrize("uri", BAD_URI_CHECKS)
def test_validate_uri_check_rejects(uri: str) -> None:
    assert validate_uri_check(uri) is False


@pytest.mark.parametrize("uri", GOOD_URI_CHECKS)
def test_validate_uri_check_accepts(uri: str) -> None:
    assert validate_uri_check(uri) is True


def test_parse_sites_counts_dropped_unsafe_entries() -> None:
    raw = json.dumps({"sites": [
        {"name": "Good", "uri_check": "https://good.example/{account}", "e_code": 200},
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
    calls = _stub_get(monkeypatch, lambda url, kw: FakeResp(text="yes") if "zq" not in url else FakeResp(status_code=404))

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
        return FakeResp(status_code=404) if "zq" in url else FakeResp(status_code=302, text="ok present")

    monkeypatch.setattr(oh, "get", _get)

    status, _, _ = asyncio.run(check_site(site, "octocat", asyncio.Semaphore(1)))
    assert status == "hit"


# ---- httpx errors in check_site (F2) --------------------------------------
def test_check_site_unknown_on_httpx_invalid_url(monkeypatch) -> None:
    site = {"name": "X", "uri_check": "https://x.example/{account}", "e_code": 200}

    async def _get(url, **kw):
        raise httpx.InvalidURL("bad url")

    monkeypatch.setattr(oh, "get", _get)

    status, _, _ = asyncio.run(check_site(site, "octocat", asyncio.Semaphore(1)))
    assert status == "unknown"


def test_check_site_unknown_on_generic_httpx_error(monkeypatch) -> None:
    site = {"name": "X", "uri_check": "https://x.example/{account}", "e_code": 200}

    async def _get(url, **kw):
        raise httpx.HTTPError("connection gone")

    monkeypatch.setattr(oh, "get", _get)

    status, _, _ = asyncio.run(check_site(site, "octocat", asyncio.Semaphore(1)))
    assert status == "unknown"


def test_one_bad_template_does_not_fail_the_run(make_enricher, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    write_cache(json.dumps({"sites": [
        {"name": "Good", "uri_check": "https://good.example/{account}", "e_code": 200, "e_string": "yes", "valid": True},
        {"name": "Bad", "uri_check": "https://x.example/{account}", "e_code": 200, "valid": True},
    ]}))

    async def _get(url, **kw):
        if "zq" in url:
            return FakeResp(status_code=404)  # negative control misses
        if "good.example" in url:
            return FakeResp(text="yes")
        raise httpx.InvalidURL("bad")

    monkeypatch.setattr(oh, "get", _get)

    out = _run(make_enricher(UsernameToWmnSites, {"authorized": "yes"}), [Username(value="octocat")])

    # the bad template produced "unknown", not a failure; the good hit survives its negative control
    assert [o.platform for o in out] == ["Good"]


# ---- corrupt cache (F2) ----------------------------------------------------
def test_corrupt_cache_is_deleted_and_refetched(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    write_cache("this is not json {")  # corrupt
    calls = _stub_get(monkeypatch, lambda url, kw: FakeResp(payload={"sites": [{"name": "New", "uri_check": "https://new.example/{account}", "e_code": 200, "valid": True}]}))

    sites, dropped = asyncio.run(load_sites())

    assert [s["name"] for s in sites] == ["New"]
    assert len(calls) == 1  # refetched exactly once
    assert dropped == 0
    assert "New" in (read_cache() or "")  # cache rewritten with valid data


# ---- wrong-shape / nested cache (F3) --------------------------------------
@pytest.mark.parametrize("bad", [
    '{"message": "rate limit"}',  # valid JSON, no site list
    '[]',  # empty list
    'null',
    '{}',
    '{"sites": "oops"}',  # sites is not a list
    '{"sites": []}',  # empty sites list
])
def test_wrong_shape_cache_is_refetched(monkeypatch, tmp_path, bad) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    write_cache(bad)
    calls = _stub_get(monkeypatch, lambda url, kw: FakeResp(payload={"sites": [{"name": "New", "uri_check": "https://new.example/{account}", "e_code": 200, "valid": True}]}))

    sites, _ = asyncio.run(load_sites())

    assert [s["name"] for s in sites] == ["New"]
    assert len(calls) == 1  # treated as corrupt and refetched once


def test_deeply_nested_cache_is_refetched(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    write_cache("[" * 20000 + "]" * 20000)  # json.loads raises RecursionError
    calls = _stub_get(monkeypatch, lambda url, kw: FakeResp(payload={"sites": [{"name": "New", "uri_check": "https://new.example/{account}", "e_code": 200, "valid": True}]}))

    sites, _ = asyncio.run(load_sites())

    assert [s["name"] for s in sites] == ["New"]
    assert len(calls) == 1


# ---- blocked vs not-found vs unknown --------------------------------------
def test_is_blocked_markers() -> None:
    assert is_blocked(403, "") is True
    assert is_blocked(429, "") is True
    assert is_blocked(200, "Just a moment...") is True
    assert is_blocked(200, "cf-chl-abc") is True
    assert is_blocked(200, "Attention Required") is True
    assert is_blocked(200, "normal page") is False
    assert is_blocked(404, "") is False
    assert is_blocked(500, "") is False


def test_403_status_is_blocked(monkeypatch) -> None:
    site = {"name": "X", "uri_check": "https://x.example/{account}", "e_code": 200}

    async def _get(url, **kw):
        return FakeResp(status_code=403, text="forbidden")

    monkeypatch.setattr(oh, "get", _get)

    status, _, _ = asyncio.run(check_site(site, "octocat", asyncio.Semaphore(1)))
    assert status == "blocked"


def test_429_status_is_blocked(monkeypatch) -> None:
    site = {"name": "X", "uri_check": "https://x.example/{account}", "e_code": 200}

    async def _get(url, **kw):
        return FakeResp(status_code=429, text="rate limited")

    monkeypatch.setattr(oh, "get", _get)

    status, _, _ = asyncio.run(check_site(site, "octocat", asyncio.Semaphore(1)))
    assert status == "blocked"


def test_challenge_body_is_blocked(monkeypatch) -> None:
    site = {"name": "X", "uri_check": "https://x.example/{account}", "e_code": 200, "e_string": "ok"}

    async def _get(url, **kw):
        return FakeResp(status_code=200, text="Just a moment... cf-chl challenge")

    monkeypatch.setattr(oh, "get", _get)

    status, _, _ = asyncio.run(check_site(site, "octocat", asyncio.Semaphore(1)))
    assert status == "blocked"


def test_404_is_miss_not_blocked(monkeypatch) -> None:
    site = {"name": "X", "uri_check": "https://x.example/{account}", "e_code": 200}

    async def _get(url, **kw):
        return FakeResp(status_code=404, text="not found")

    monkeypatch.setattr(oh, "get", _get)

    status, _, _ = asyncio.run(check_site(site, "octocat", asyncio.Semaphore(1)))
    assert status == "miss"


def test_blocked_site_is_counted_not_no_account(make_enricher, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    write_cache(json.dumps({"sites": [{"name": "Cloudflare", "uri_check": "https://cf.example/{account}", "e_code": 200, "e_string": "hello", "valid": True}]}))
    _stub_get(monkeypatch, lambda url, kw: FakeResp(status_code=403, text="forbidden"))

    out = _run(make_enricher(UsernameToWmnSites, {"authorized": "yes"}), [Username(value="octocat")])

    assert out == []  # blocked: no account claimed
    from flowsint_core.core.logger import Logger
    assert any("blocked" in str(m) for lvl, _, m in Logger.calls if lvl == "warn")


# ---- negative control ------------------------------------------------------
def test_control_account_is_deterministic() -> None:
    a = control_account("Twitter", "octocat")
    assert a == control_account("Twitter", "octocat")
    assert a.startswith("zq") and len(a) == 16
    assert control_account("Twitter", "octocat") != control_account("Twitter", "other")
    assert control_account("A", "octocat") != control_account("B", "octocat")


def test_control_hit_drops_the_site(make_enricher, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    write_cache(json.dumps({"sites": [{"name": "Twitter", "uri_check": "https://twitter.com/{account}", "e_code": 200, "e_string": "hello", "valid": True}]}))
    # uniform response: the invented control account also "exists", so the site is unreliable
    _stub_get(monkeypatch, lambda url, kw: FakeResp(text="hello profile"))

    out = _run(make_enricher(UsernameToWmnSites, {"authorized": "yes"}), [Username(value="octocat")])

    assert out == []
    from flowsint_core.core.logger import Logger
    assert any("uncertain-control-hit" in str(m) for lvl, _, m in Logger.calls if lvl == "warn")


def test_control_miss_keeps_the_hit(make_enricher, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WMN_CACHE_DIR", str(tmp_path))
    write_cache(json.dumps({"sites": [{"name": "Twitter", "uri_check": "https://twitter.com/{account}", "e_code": 200, "e_string": "hello", "valid": True}]}))
    _stub_get(monkeypatch, lambda url, kw: FakeResp(text="hello profile") if "zq" not in url else FakeResp(status_code=404))

    out = _run(make_enricher(UsernameToWmnSites, {"authorized": "yes"}), [Username(value="octocat")])

    assert len(out) == 1
    assert out[0].nodeLabel == "twitter:octocat"
