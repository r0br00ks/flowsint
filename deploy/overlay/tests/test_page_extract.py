"""Unit tests for page_extract.py: wallet/email/phone regexes and the page fetch loop.

Every HTTP call goes through a fake AsyncClient; nothing leaves the process.
"""

import asyncio

import httpx
import pytest

from flowsint_enrichers import page_extract as pe

BTC = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"
ETH = "0x52908400098527886E0F7030069857D2E4169EE7"
BECH32 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"


def cfemail(value: str, key: int = 0x42) -> str:
    return f"{key:02x}" + "".join(f"{ord(ch) ^ key:02x}" for ch in value)


class FakePageResponse:
    def __init__(self, url, status=200, text="", content_type="text/html"):
        self.url = url
        self.status_code = status
        self.text = text
        self.headers = {"content-type": content_type}


class FakePageClient:
    def __init__(self, routes, calls):
        self._routes = routes
        self._calls = calls

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return False

    async def get(self, url):
        self._calls.append(url)
        result = self._routes.get(url, FakePageResponse(url, status=404))
        if isinstance(result, Exception):
            raise result
        return result


def install_pages(monkeypatch, routes):
    calls = []

    def factory(*args, **kwargs):
        return FakePageClient(routes, calls)

    monkeypatch.setattr(pe.httpx, "AsyncClient", factory)
    return calls


def test_b58check_accepts_a_valid_address_and_rejects_a_bad_checksum():
    assert pe._b58check(BTC) == 0
    assert pe._b58check(BTC[:-1] + "U") is None
    assert pe._b58check("not-base58-0OIl") is None


def test_bech32_accepts_lowercase_valid_and_rejects_tampering():
    assert pe._bech32_ok(BECH32) is True
    assert pe._bech32_ok(BECH32.upper()) is False
    assert pe._bech32_ok("bc1notavalidchecksumxxxxxxxxxxxxxxxx") is False


def test_wallets_in_finds_each_chain_once():
    text = f"pay {BTC} or {ETH} or {BECH32}; again {BTC}"

    found = pe.wallets_in(text)

    assert found == {ETH: "Ethereum", BECH32: "Bitcoin", BTC: "Bitcoin"}


def test_wallets_in_ignores_a_lookalike_with_a_bad_checksum():
    assert pe.wallets_in("1BoatSLRHtKNngkdXEeobR76b53LETtpyU") == {}


def test_emails_in_finds_plain_and_cloudflare_obfuscated_addresses():
    html = (
        "<p>sales@acme.org</p>"
        f'<a href="/cdn-cgi/l/email-protection#{cfemail("hello@acme.org")}">mail</a>'
    )

    assert pe.emails_in(html) == {"sales@acme.org", "hello@acme.org"}


def test_emails_in_joins_bracket_at_obfuscation_and_lowercases():
    assert pe.emails_in("Write to Info [at] Acme.ORG") == {"info@acme.org"}


def test_emails_in_drops_junk_tlds_and_placeholder_domains():
    html = "logo@acme.png a@example.com b@sentry.io c@wixpress.com good@acme.dev"

    assert pe.emails_in(html) == {"good@acme.dev"}


def test_phones_in_reads_tel_links_and_international_numbers():
    html = (
        '<a href="tel:+1-555-123-4567">call</a> '
        "<p>or +44 20 7946 0958</p>"
        '<a href="tel:123">too short</a>'
    )

    assert pe.phones_in(html) == {"+15551234567", "+442079460958"}


def test_site_urls_tries_both_apex_and_www():
    assert pe.site_urls("acme.org") == ["https://acme.org/", "https://www.acme.org/"]
    assert pe.site_urls("www.acme.org") == ["https://www.acme.org/"]


def test_fetch_pages_returns_main_page_plus_html_contact_pages(monkeypatch):
    routes = {
        "https://acme.org/": FakePageResponse("https://acme.org/", text="<h1>home</h1>"),
        "https://acme.org/contact": FakePageResponse(
            "https://acme.org/contact", text="<h1>contact</h1>"
        ),
        "https://acme.org/contact-us": FakePageResponse(
            "https://acme.org/contact-us", text="json", content_type="application/json"
        ),
    }
    calls = install_pages(monkeypatch, routes)

    pages = asyncio.run(pe.fetch_pages("https://acme.org/", deep=True, max_extra=2))

    assert pages == {
        "https://acme.org/": "<h1>home</h1>",
        "https://acme.org/contact": "<h1>contact</h1>",
    }
    assert calls == ["https://acme.org/", "https://acme.org/contact", "https://acme.org/contact-us"]


def test_fetch_pages_deep_false_fetches_only_the_main_page(monkeypatch):
    calls = install_pages(
        monkeypatch, {"https://acme.org/": FakePageResponse("https://acme.org/", text="home")}
    )

    pages = asyncio.run(pe.fetch_pages("https://acme.org/", deep=False))

    assert pages == {"https://acme.org/": "home"}
    assert calls == ["https://acme.org/"]


def test_fetch_pages_uses_the_redirected_url_as_the_page_key(monkeypatch):
    install_pages(
        monkeypatch,
        {"https://acme.org/": FakePageResponse("https://www.acme.org/", text="redirected")},
    )

    pages = asyncio.run(pe.fetch_pages("https://acme.org/", deep=False))

    assert pages == {"https://www.acme.org/": "redirected"}


def test_fetch_pages_raises_source_error_on_an_error_status(monkeypatch):
    install_pages(monkeypatch, {"https://acme.org/": FakePageResponse("https://acme.org/", 503)})

    with pytest.raises(pe.oh.SourceError, match="HTTP 503"):
        asyncio.run(pe.fetch_pages("https://acme.org/", deep=False))


def test_fetch_pages_raises_source_error_on_a_transport_error(monkeypatch):
    install_pages(monkeypatch, {"https://acme.org/": httpx.ConnectError("no route")})

    with pytest.raises(pe.oh.SourceError, match="ConnectError"):
        asyncio.run(pe.fetch_pages("https://acme.org/", deep=False))


def test_fetch_pages_skips_an_extra_page_that_fails(monkeypatch):
    routes = {
        "https://acme.org/": FakePageResponse("https://acme.org/", text="home"),
        "https://acme.org/contact": httpx.ReadTimeout("slow"),
        "https://acme.org/contact-us": FakePageResponse(
            "https://acme.org/contact-us", text="contact"
        ),
    }
    install_pages(monkeypatch, routes)

    pages = asyncio.run(pe.fetch_pages("https://acme.org/", deep=True, max_extra=2))

    assert pages == {"https://acme.org/": "home", "https://acme.org/contact-us": "contact"}
