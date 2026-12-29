"""Standalone unit tests for all 6 root-cause overlay fixes (techbrooks.ca sketch bb29c2a5).

Runs cleanly under `pytest --noconftest deploy/overlay/tests/test_techbrooks_root_fixes.py -q`.
Uses only stdlib, pydantic, httpx, and pytest (no Neo4j, Celery, or network calls).
"""

import asyncio
import importlib.util
import sys
import types
from pathlib import Path
from typing import Any, Dict, List

import httpx
import pytest
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parents[3]
ENRICHERS = ROOT / "deploy/overlay/enrichers"


def _load_module(name: str, rel_path: str):
    path = ENRICHERS / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _install_stubs():
    """Minimal package stubs so overlay helpers import under --noconftest."""
    if "flowsint_enrichers" not in sys.modules:
        pkg = types.ModuleType("flowsint_enrichers")
        pkg.__path__ = [str(ENRICHERS)]
        sys.modules["flowsint_enrichers"] = pkg

    if "flowsint_enrichers.osint_http" not in sys.modules:
        oh = types.ModuleType("flowsint_enrichers.osint_http")

        class SourceError(Exception):
            pass

        oh.SourceError = SourceError
        sys.modules["flowsint_enrichers.osint_http"] = oh

    url_cleanup = _load_module("flowsint_enrichers.url_cleanup", "url_cleanup.py")
    tech_normalize = _load_module("flowsint_enrichers.tech_normalize", "tech_normalize.py")
    page_extract = _load_module("flowsint_enrichers.page_extract", "page_extract.py")
    return url_cleanup, tech_normalize, page_extract


uc, tn, pe = _install_stubs()


class _FakeTech(BaseModel):
    name: str
    version: str | None = None
    category: str | None = None
    source: str | None = None
    nodeLabel: str = ""


def _cfemail(value: str, key: int = 0x5A) -> str:
    return f"{key:02x}" + "".join(f"{ord(ch) ^ key:02x}" for ch in value)


# ---------------------------------------------------------------------------
# 1. Technology deduplication & canonicalization
# ---------------------------------------------------------------------------

def test_canonical_tech_name_collapses_casing_and_aliases():
    assert tn.canonical_tech_name("CloudFlare") == "Cloudflare"
    assert tn.canonical_tech_name("cloudflare") == "Cloudflare"
    assert tn.canonical_tech_name("Litespeed Cache") == "LiteSpeed Cache"
    assert tn.canonical_tech_name("LiteSpeed Cache") == "LiteSpeed Cache"
    assert tn.canonical_tech_name("JQuery") == "jQuery"
    assert tn.canonical_tech_name("jquery") == "jQuery"
    assert tn.canonical_tech_name("All in One SEO Pack") == "All in One SEO"
    assert tn.canonical_tech_name("All in One SEO (AIOSEO)") == "All in One SEO"
    assert tn.canonical_tech_name("All in One SEO") == "All in One SEO"
    assert tn.canonical_tech_name("CustomWidget") == "CustomWidget"


def test_dedupe_technologies_prefers_versioned_and_backfills_metadata():
    raw = [
        _FakeTech(name="CloudFlare", version=None, category="cdn", source="DNS"),
        _FakeTech(name="cloudflare", version="2024.1", source="httpx"),
        _FakeTech(name="Litespeed Cache", version=None, source="WhatWeb"),
        _FakeTech(name="LiteSpeed Cache", version="6.2", source="httpx"),
        _FakeTech(name="LiteSpeed Cache", version="6.2.1", source="WhatWeb"),
        _FakeTech(name="JQuery", version=None, source="httpx"),
        _FakeTech(name="jQuery", version="3.7.1", source="WhatWeb"),
        _FakeTech(name="All in One SEO Pack", version=None, source="httpx"),
        _FakeTech(name="All in One SEO (AIOSEO)", version="4.5.3", source="WhatWeb"),
    ]
    deduped = tn.dedupe_technologies(raw)
    by_name = {t.name: t for t in deduped}

    assert list(by_name.keys()) == [
        "Cloudflare",
        "LiteSpeed Cache",
        "jQuery",
        "All in One SEO",
    ]
    assert by_name["Cloudflare"].version == "2024.1"
    assert by_name["Cloudflare"].category == "cdn"
    assert by_name["LiteSpeed Cache"].version == "6.2.1"
    assert by_name["jQuery"].version == "3.7.1"
    assert by_name["All in One SEO"].version == "4.5.3"
    assert by_name["All in One SEO"].nodeLabel == "All in One SEO 4.5.3"


# ---------------------------------------------------------------------------
# 2. URL canonicalization, junk filtering & Phrase cleanup
# ---------------------------------------------------------------------------

def test_is_junk_url_filters_noise_and_keeps_real_pages():
    junk = [
        "https://techbrooks.ca/?wc-ajax=get_refreshed_fragments",
        "https://techbrooks.ca/?s={search_term_string}",
        "https://techbrooks.ca/?s=%7Bsearch_term_string%7D",
        "https://techbrooks.ca/feed/",
        "https://techbrooks.ca/comments/feed/",
        "https://techbrooks.ca/default-sitemap.xsl",
        "https://techbrooks.ca/favicon.ico",
        "https://techbrooks.ca/wp-content/uploads/2024/01/style.css",
        "https://techbrooks.ca/wp-content/uploads/2024/01/bundle.js",
        "https://techbrooks.ca/wp-content/uploads/2024/01/logo.svg",
        "https://techbrooks.ca/wp-content/uploads/2024/01/photo.png",
        "https://techbrooks.ca/wp-content/uploads/2024/01/banner.jpg",
        "https://techbrooks.ca/2024/05/",
        "https://techbrooks.ca/2024/05/12/",
    ]
    for u in junk:
        assert uc.is_junk_url(u) is True, f"expected junk: {u}"

    real = [
        "https://techbrooks.ca/",
        "https://techbrooks.ca/about-us",
        "https://techbrooks.ca/contact",
        "https://techbrooks.ca/wp-content/uploads/report.pdf",
        "https://techbrooks.ca/services/networking",
    ]
    for u in real:
        assert uc.is_junk_url(u) is False, f"expected real: {u}"


def test_dedupe_urls_collapses_http_https_www_and_trailing_slash():
    urls = [
        "http://www.techbrooks.ca/about/",
        "https://www.techbrooks.ca/about",
        "https://techbrooks.ca/about/",
        "http://techbrooks.ca/",
        "https://techbrooks.ca",
        "https://techbrooks.ca/feed/",
    ]
    assert uc.dedupe_urls(urls) == [
        "https://techbrooks.ca/about",
        "https://techbrooks.ca/",
    ]


def test_clean_phrase_text_removes_blank_line_blocks():
    raw = "\n\n\n   Home - TECHBROOKS   \n\n\n"
    assert uc.clean_phrase_text(raw) == "Home - TECHBROOKS"

    multiline = "\r\n  Line   One  \r\n\r\n\r\n\tLine\tTwo\r\n\r\n"
    assert uc.clean_phrase_text(multiline) == "Line One\nLine Two"


# ---------------------------------------------------------------------------
# 3. Deep contact / CF-email / JSON-LD / social extraction
# ---------------------------------------------------------------------------

def test_cfemail_decoding_data_attr_and_cdn_cgi_link():
    e1 = "owner@techbrooks.ca"
    e2 = "support@techbrooks.ca"
    html = (
        f'<span class="__cf_email__" data-cfemail="{_cfemail(e1)}">[email protected]</span>'
        f'<a href="/cdn-cgi/l/email-protection#{_cfemail(e2, key=0x2B)}">mail</a>'
        '<a href="mailto:Info@TechBrooks.ca?subject=Hi">info</a>'
    )
    assert pe.emails_in(html) == {
        "owner@techbrooks.ca",
        "support@techbrooks.ca",
        "info@techbrooks.ca",
    }


def test_jsonld_extracts_org_owner_phone_email_address_and_sameas():
    html = """
    <html><head>
    <script type="application/ld+json">
    {
      "@context": "https://schema.org",
      "@graph": [
        {
          "@type": "LocalBusiness",
          "name": "TechBrooks Inc.",
          "url": "https://techbrooks.ca",
          "telephone": "+1 (604) 555-0199",
          "email": "hello@techbrooks.ca",
          "address": {
            "@type": "PostalAddress",
            "streetAddress": "123 Main St",
            "addressLocality": "Vancouver",
            "addressRegion": "BC",
            "postalCode": "V6B 1A1",
            "addressCountry": "CA"
          },
          "contactPoint": {
            "@type": "ContactPoint",
            "telephone": "+1-604-555-0100",
            "email": "dispatch@techbrooks.ca"
          },
          "founder": {
            "@type": "Person",
            "name": "Jane Brooks",
            "jobTitle": "Founder & CEO",
            "email": "jane@techbrooks.ca",
            "sameAs": ["https://www.linkedin.com/in/janebrooks"]
          },
          "sameAs": [
            "https://github.com/techbrooks",
            "https://x.com/techbrooks"
          ]
        }
      ]
    }
    </script>
    </head><body>
      <address>456 Side Ave, Burnaby, BC</address>
      <a href="https://facebook.com/sharer/sharer.php?u=x">share</a>
    </body></html>
    """
    jld = pe.extract_jsonld(html)
    assert "hello@techbrooks.ca" in jld["emails"]
    assert "dispatch@techbrooks.ca" in jld["emails"]
    assert "jane@techbrooks.ca" in jld["emails"]
    assert "+16045550199" in jld["phones"]
    assert "+16045550100" in jld["phones"]
    assert jld["organizations"][0]["name"] == "TechBrooks Inc."
    assert jld["individuals"][0]["name"] == "Jane Brooks"
    assert jld["individuals"][0]["job_title"] == "Founder & CEO"
    assert len(jld["addresses"]) == 1
    assert jld["addresses"][0]["address"] == "123 Main St"
    assert jld["addresses"][0]["zip"] == "V6B 1A1"

    addrs = pe.addresses_in(html)
    assert len(addrs) == 2

    socials = pe.social_accounts_in(html)
    pairs = {(s["platform"], s["username"]) for s in socials}
    assert ("github", "techbrooks") in pairs
    assert ("twitter", "techbrooks") in pairs
    assert ("linkedin", "janebrooks") in pairs
    assert not any(s["platform"] == "facebook" for s in socials)


def test_extra_paths_include_contact_and_identity_subpages():
    for path in ("/contact", "/contact-us", "/about", "/about-us", "/find-us", "/team", "/privacy", "/imprint"):
        assert path in pe.EXTRA_PATHS


# ---------------------------------------------------------------------------
# 4. WordPress author & /wp-json/wp/v2/users extraction
# ---------------------------------------------------------------------------

def test_wp_authors_from_html():
    html = (
        '<a href="https://techbrooks.ca/author/r0br00ks/">Ronald Brooks</a>'
        '<a href="/author/admin/">admin</a>'
        '<a href="/author/123/">123</a>'
    )
    authors = pe.wp_authors_from_html(html)
    assert authors == {"r0br00ks": "Ronald Brooks", "admin": None}


def test_fetch_wp_users_handles_200_and_ignores_403_404(monkeypatch):
    class FakeResp:
        def __init__(self, status, data=None, ctype="application/json"):
            self.status_code = status
            self._data = data
            self.headers = {"content-type": ctype}

        def json(self):
            return self._data

    def make_client(resp):
        class FakeClient:
            def __init__(self, *a, **kw):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def get(self, url):
                return resp

        return FakeClient

    monkeypatch.setattr(
        pe.httpx,
        "AsyncClient",
        make_client(FakeResp(200, [{"slug": "jdoe", "name": "Jane Doe", "link": "https://x/author/jdoe/"}])),
    )
    users = asyncio.run(pe.fetch_wp_users("https://techbrooks.ca"))
    assert users == [{"slug": "jdoe", "name": "Jane Doe", "url": "https://x/author/jdoe/", "description": None}]

    for code in (401, 403, 404):
        monkeypatch.setattr(pe.httpx, "AsyncClient", make_client(FakeResp(code, {})))
        assert asyncio.run(pe.fetch_wp_users("https://techbrooks.ca")) == []


# ---------------------------------------------------------------------------
# 5 & 6. Machine document wiring and multi-hop auto-pivoting checks
# ---------------------------------------------------------------------------

def test_machine_files_wire_documents_and_multihop_pivots():
    mb_src = (ENRICHERS / "machine_base.py").read_text()
    mdr_src = (ENRICHERS / "domain/machine_domain_recon.py").read_text()
    mra_src = (ENRICHERS / "domain/machine_run_all.py").read_text()

    # Step 5: documents wired
    assert '"domain_to_documents"' in mdr_src
    assert '"organization_to_documents"' in mb_src

    # Step 6: multi-hop rules
    for step in (
        "website_to_addresses",
        "website_to_organizations",
        "website_to_individuals",
        "website_to_social_accounts",
        "website_to_wp_authors",
        "email_to_holehe",
        "organization_to_documents",
        "organization_to_devices_shodan",
        "technology_to_cves_hexbrain",
        "technology_to_eol",
        "technology_to_exploits_searchsploit",
        "cve_to_exploits_searchsploit",
        "cve_to_epss_kev",
    ):
        assert f'"{step}"' in mb_src, f"missing in machine_base.py: {step}"

    for step in ("domain_to_documents", "domain_to_devices_shodan", "domain_to_devices_zoomeye"):
        assert f'"{step}"' in mdr_src, f"missing in machine_domain_recon.py: {step}"

    # Free RunAll keeps _shodan excluded so existing policy tests remain valid
    assert '"_shodan"' in mra_src
    assert '"domain_to_documents"' in mra_src


def test_overlay_python_files_compile_cleanly():
    targets = [
        "tech_normalize.py",
        "url_cleanup.py",
        "page_extract.py",
        "machine_base.py",
        "domain/to_technologies_dns.py",
        "domain/to_wayback_urls.py",
        "domain/machine_domain_recon.py",
        "domain/machine_run_all.py",
        "website/to_technologies.py",
        "website/to_technologies_whatweb.py",
        "website/to_links.py",
        "website/to_crawler.py",
        "website/to_text.py",
        "website/to_page_data.py",
    ]
    for rel in targets:
        p = ENRICHERS / rel
        compile(p.read_text(), str(p), "exec")
