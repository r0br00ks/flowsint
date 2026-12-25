"""Discover live primary domains for an Organization/Brand name via passive DNS-over-HTTPS.

Given a brand/org name such as "Techbrooks" or "Trupanion Inc.", strips common legal suffixes,
normalizes the slug, and checks a curated set of primary TLDs via DoH so small/private brands
that lack public crt.sh org-field certs or GLEIF filings still resolve straight to their real
website/domain (e.g. techbrooks.ca).
"""

import asyncio
import re
from typing import Any, Dict, List

from flowsint_enrichers import dns_doh as doh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain
from flowsint_types.organization import Organization

LEGAL_SUFFIXES = {
    "inc",
    "incorporated",
    "llc",
    "ltd",
    "limited",
    "corp",
    "corporation",
    "co",
    "company",
    "gmbh",
    "plc",
    "sa",
    "ag",
    "bv",
    "nv",
    "pty",
    "group",
    "holdings",
}

BRAND_TLDS = ("com", "ca", "org", "net", "io", "co", "ai", "dev", "app", "tech", "info", "biz")


def brand_slugs(org_name: str) -> List[str]:
    """Derive clean candidate domain labels from an organization or brand name."""
    cleaned = re.sub(r"[^a-z0-9\s-]", " ", (org_name or "").lower()).strip()
    tokens = [t for t in re.split(r"\s+", cleaned) if t]
    while len(tokens) > 1 and tokens[-1] in LEGAL_SUFFIXES:
        tokens.pop()
    if not tokens:
        return []
    joined = "".join(tokens)
    hyphen = "-".join(tokens)
    slugs: List[str] = []
    for s in (joined, hyphen):
        s = s.strip("-")
        if 2 <= len(s) <= 63 and s not in slugs:
            slugs.append(s)
    return slugs


async def _resolves(domain: str) -> bool:
    try:
        ans = await doh.query(domain, "A")
        if ans:
            return True
        ans_mx = await doh.query(domain, "MX")
        return bool(ans_mx)
    except Exception:
        return False


@flowsint_enricher
class OrganizationToBrandDomains(FetchEnricher):
    """[DNS DoH] Discovers live primary domains (.com, .ca, .org, .net, .io, .co, .ai, ...) for an Organization or brand name so discovery immediately pivots into its real domains."""

    InputType = Organization
    OutputType = Domain
    RELATIONSHIP = "OWNS_DOMAIN"
    SOURCE = "Brand Domain Discovery"

    @classmethod
    def name(cls) -> str:
        return "organization_to_brand_domains"

    @classmethod
    def category(cls) -> str:
        return "Organization"

    @classmethod
    def key(cls) -> str:
        return "name"

    def label_of(self, item: Organization) -> str:
        return item.name

    async def fetch(self, item: Organization) -> List[str]:
        slugs = brand_slugs(item.name)
        if not slugs:
            return []
        candidates = [f"{slug}.{tld}" for slug in slugs for tld in BRAND_TLDS]
        results = await asyncio.gather(*[_resolves(c) for c in candidates])
        return [dom for dom, ok in zip(candidates, results) if ok]

    def build(self, item: Organization, data: List[str]) -> List[Domain]:
        return [Domain(domain=d) for d in data]


InputType = OrganizationToBrandDomains.InputType
OutputType = OrganizationToBrandDomains.OutputType
