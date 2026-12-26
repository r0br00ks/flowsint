"""Maltego-style Person OSINT: targeted search-engine dorking for an Individual via Tavily.

Runs structured public-web dorks for a person's full name (including flexible name-order
variants like middle-name-first, e.g. "Imran Paul Mall" -> "Paul Imran Mall") across
LinkedIn/professional, major social platforms, email/contact mentions, and general web/news.
Extracts typed SocialAccount, Username, Email, Organization (employer), Location (city/region),
Website, Domain, and Finding nodes so Flowsint can correlate and pivot automatically.
"""

import asyncio
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers import page_extract as pe
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.address import Location
from flowsint_types.domain import Domain
from flowsint_types.email import Email
from flowsint_types.finding import Finding
from flowsint_types.individual import Individual
from flowsint_types.organization import Organization
from flowsint_types.social_account import SocialAccount
from flowsint_types.username import Username
from flowsint_types.website import Website

# (host_suffix, platform_name, regex_on_path_to_extract_handle)
SOCIAL_PATTERNS: List[Tuple[str, str, re.Pattern]] = [
    ("linkedin.com", "LinkedIn", re.compile(r"^/in/([^/?#]+)", re.I)),
    ("github.com", "GitHub", re.compile(r"^/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))(?:/|$)")),
    ("instagram.com", "Instagram", re.compile(r"^/([A-Za-z0-9._]{2,30})(?:/|$)")),
    ("facebook.com", "Facebook", re.compile(r"^/(?!profile\.php|pages|groups|events|watch|reel|share)([A-Za-z0-9.]{3,50})(?:/|$)")),
    ("x.com", "X", re.compile(r"^/(?!(?:search|explore|home|i|hashtag)(?:/|$))([A-Za-z0-9_]{2,20})(?:/|$)")),
    ("twitter.com", "X", re.compile(r"^/(?!(?:search|explore|home|i|hashtag)(?:/|$))([A-Za-z0-9_]{2,20})(?:/|$)")),
    ("tiktok.com", "TikTok", re.compile(r"^/@([A-Za-z0-9._]{2,30})(?:/|$)")),
    ("youtube.com", "YouTube", re.compile(r"^/@([A-Za-z0-9._-]{2,40})(?:/|$)")),
    ("reddit.com", "Reddit", re.compile(r"^/(?:u|user)/([A-Za-z0-9_-]{2,30})(?:/|$)")),
]

NOISE_HANDLES = {"p", "reel", "reels", "explore", "stories", "posts", "about", "login", "signup", "help", "privacy", "terms", "public", "people", "dir", "pub"}
SOCIAL_HOSTS = {s[0] for s in SOCIAL_PATTERNS}

NOISE_ORGS = {
    "linkedin", "facebook", "instagram", "twitter", "x", "github", "youtube", "tiktok",
    "self-employed", "self employed", "freelance", "freelancer", "retired", "student",
    "home", "work", "present", "none", "n/a", "confidential", "stealth", "profile",
}

_ORG_PATTERNS: List[re.Pattern] = [
    # LinkedIn structured snippet: "Experience: 4Refuel · Education: ..."
    re.compile(r"\bExperience:\s*([A-Za-z0-9][A-Za-z0-9 &.,'/\-]{1,60}?)(?=\s*(?:·|\||•|\n|$))", re.I),
    # Facebook / social / LinkedIn bio: "Works at 4Refuel", "Employed at Acme Corp"
    re.compile(r"\b(?:Works at|Working at|Employed at|Worked at|Currently at)\s+([A-Za-z0-9][A-Za-z0-9 &.,'/\-]{1,60}?)(?=\s*(?:·|\||•|,|\.|\n|$))", re.I),
    # LinkedIn title: "Paul Imran Mall - IT Specialist at 4Refuel | LinkedIn"
    re.compile(r"\s[-–—]\s[^|\n]{2,60}?\bat\s+([A-Za-z0-9][A-Za-z0-9 &.,'/\-]{1,50}?)(?=\s*(?:\||·|•|[-–—]|\n|$))", re.I),
]

_LOC_PATTERNS: List[re.Pattern] = [
    # LinkedIn structured snippet: "Location: Langley, British Columbia, Canada · 500+ connections"
    re.compile(r"\bLocation:\s*([A-Za-z][A-Za-z .'\-]{1,45}(?:,\s*[A-Za-z .'\-]{2,35}){0,2})(?=\s*(?:·|\||•|\n|$))", re.I),
    # Facebook / social bio: "Lives in Langley, British Columbia", "From Vancouver, BC", "Based in Toronto"
    re.compile(r"\b(?:Lives in|From|Based in|Located in)\s+([A-Za-z][A-Za-z .'\-]{1,45}(?:,\s*[A-Za-z .'\-]{2,35}){0,2})(?=\s*(?:·|\||•|\.|\n|$))", re.I),
]

_NOISE_LOCS = {"the", "a", "an", "my", "our", "your", "here", "there", "home", "work", "world", "earth", "online", "remote"}


def parse_social_url(url: str) -> Optional[Tuple[str, str]]:
    """Return (platform, handle) if url points to a recognized social profile, else None."""
    p = urlparse(url)
    host = (p.hostname or "").lower().removeprefix("www.").removeprefix("m.")
    path = p.path or ""
    for suffix, platform, rx in SOCIAL_PATTERNS:
        if host == suffix or host.endswith("." + suffix):
            m = rx.match(path)
            if m:
                handle = m.group(1).strip("/")
                if handle and handle.lower() not in NOISE_HANDLES:
                    return platform, handle
            return platform, ""
    return None


def _person_name(item: Individual) -> str:
    if item.full_name and item.full_name.strip():
        return item.full_name.strip()
    return " ".join(x for x in (item.first_name or "", item.last_name or "") if x).strip()


def name_variants(name: str) -> List[str]:
    """Return ordered name variants for search dorking (handles middle-name-first)."""
    tokens = [t for t in name.strip().split() if t]
    if not tokens:
        return []
    variants = [" ".join(tokens)]
    if len(tokens) >= 3:
        # e.g. "Imran Paul Mall" -> "Paul Imran Mall" (common on LinkedIn/Facebook)
        swapped = " ".join([tokens[1], tokens[0], *tokens[2:]])
        if swapped.lower() != variants[0].lower():
            variants.append(swapped)
    return variants


def build_dorks(name: str) -> List[str]:
    """Build targeted Tavily queries covering exact, middle-name-first, and unquoted profiles."""
    variants = name_variants(name)
    if not variants:
        return []
    if len(variants) > 1:
        quoted = "(" + " OR ".join(f'"{v}"' for v in variants) + ")"
    else:
        quoted = f'"{variants[0]}"'
    dorks = [
        f"{quoted} site:linkedin.com/in OR site:crunchbase.com",
        f"{quoted} site:facebook.com OR site:instagram.com OR site:x.com OR site:github.com OR site:youtube.com OR site:tiktok.com",
        f'{quoted} email OR "@" OR contact OR bio',
        f"{name} site:linkedin.com/in OR site:facebook.com",
        f'"{variants[0]}"',
    ]
    return dorks


def extract_organizations(title: str, snippet: str, person_name: str = "") -> List[str]:
    """Deterministically extract employer / organization names from social & LinkedIn text."""
    text = f"{title}\n{snippet}"
    person_low = person_name.strip().lower()
    found: List[str] = []
    seen: set = set()
    for rx in _ORG_PATTERNS:
        for m in rx.finditer(text):
            raw = re.sub(r"\s+", " ", m.group(1)).strip(" .,-–—|·•")
            # Strip trailing platform tags if glued on
            raw = re.sub(r"\s*\b(?:LinkedIn|Facebook|Instagram|Profile)\b.*$", "", raw, flags=re.I).strip(" .,-–—|·•")
            low = raw.lower()
            if len(raw) < 2 or len(raw) > 60:
                continue
            if low in NOISE_ORGS or (person_low and low == person_low):
                continue
            if low not in seen:
                seen.add(low)
                found.append(raw)
    return found


def extract_locations(title: str, snippet: str) -> List[Tuple[str, str, str]]:
    """Deterministically extract (full_label, city, country) tuples from social & LinkedIn text."""
    text = f"{title}\n{snippet}"
    found: List[Tuple[str, str, str]] = []
    seen: set = set()
    for rx in _LOC_PATTERNS:
        for m in rx.finditer(text):
            raw = re.sub(r"\s+", " ", m.group(1)).strip(" .,-–—|·•")
            if len(raw) < 2 or len(raw) > 80:
                continue
            parts = [p.strip() for p in raw.split(",") if p.strip()]
            if not parts:
                continue
            city = parts[0]
            if city.lower() in _NOISE_LOCS or len(city) < 2:
                continue
            country = parts[-1] if len(parts) > 1 else ""
            key = raw.lower()
            if key not in seen:
                seen.add(key)
                found.append((raw, city, country))
    return found


async def _run_tavily_dork(client: httpx.AsyncClient, api_key: str, query: str) -> List[Dict[str, str]]:
    try:
        r = await client.post(
            "https://api.tavily.com/search",
            json={"api_key": api_key, "query": query, "max_results": 6, "search_depth": "basic"},
        )
        if r.status_code != 200:
            return []
        return [
            {
                "url": str(res.get("url") or "").strip(),
                "title": str(res.get("title") or "").strip(),
                "content": str(res.get("content") or "").strip(),
            }
            for res in (r.json().get("results") or [])
            if str(res.get("url") or "").startswith(("http://", "https://"))
        ]
    except Exception:
        return []


@flowsint_enricher
class IndividualToWebPresence(FetchEnricher):
    """[Maltego-style Person OSINT / Tavily] Runs targeted search-engine dorks (including flexible name-order variants) for a Person across LinkedIn, social media, email/contact mentions, and web pages, spawning SocialAccount, Username, Email, Organization (employer), Location (city), Website, and Domain nodes."""

    InputType = Individual
    OutputType = SocialAccount
    RELATIONSHIP = "HAS_ACCOUNT"
    SOURCE = "Person Web OSINT"

    @classmethod
    def name(cls) -> str:
        return "individual_to_web_presence"

    @classmethod
    def category(cls) -> str:
        return "Individual"

    @classmethod
    def key(cls) -> str:
        return "full_name"

    def label_of(self, item: Individual) -> str:
        return _person_name(item)

    async def fetch(self, item: Individual) -> Dict[str, Any]:
        name = _person_name(item)
        if not name:
            return {"name": "", "hits": []}
        api_key = oh.env("TAVILY_API_KEY")
        if not api_key:
            raise oh.SourceError("TAVILY_API_KEY is not set on this container.")

        dorks = build_dorks(name)
        async with httpx.AsyncClient(timeout=25.0) as client:
            batches = await asyncio.gather(*[_run_tavily_dork(client, api_key, q) for q in dorks])

        seen_urls: set = set()
        hits: List[Dict[str, str]] = []
        for batch in batches:
            for h in batch:
                u = h["url"]
                if u not in seen_urls:
                    seen_urls.add(u)
                    hits.append(h)
        return {"name": name, "hits": hits[:25]}

    def build(self, item: Individual, data: Dict[str, Any]) -> List[Any]:
        name = data.get("name") or _person_name(item)
        hits = data.get("hits") or []
        out: List[Any] = []
        seen_social: set = set()
        seen_users: set = set()
        seen_emails: set = set()
        seen_orgs: set = set()
        seen_locs: set = set()
        seen_sites: set = set()
        seen_domains: set = set()

        for h in hits:
            u = h["url"]
            title = h.get("title") or ""
            snippet = h.get("content") or ""

            # Extract emails from snippet/title
            for em in pe.emails_in(f"{title}\n{snippet}"):
                if em not in seen_emails:
                    seen_emails.add(em)
                    try:
                        out.append((Email(email=em), "HAS_EMAIL"))
                    except Exception:
                        pass

            # Extract employers / organizations from LinkedIn & social bios
            for org in extract_organizations(title, snippet, person_name=name):
                if org.lower() not in seen_orgs and len(seen_orgs) < 6:
                    seen_orgs.add(org.lower())
                    try:
                        out.append((Organization(name=org), "WORKS_AT"))
                    except Exception:
                        pass

            # Extract city / region locations from LinkedIn & social bios
            for full_loc, city, country in extract_locations(title, snippet):
                if full_loc.lower() not in seen_locs and len(seen_locs) < 5:
                    seen_locs.add(full_loc.lower())
                    try:
                        out.append(
                            (
                                Location(address=full_loc, city=city, country=country, zip=""),
                                "LOCATED_IN",
                            )
                        )
                    except Exception:
                        pass

            soc = parse_social_url(u)
            if soc:
                platform, handle = soc
                key = (platform.lower(), handle.lower() or u.lower())
                if key not in seen_social:
                    seen_social.add(key)
                    try:
                        out.append(
                            (
                                SocialAccount(
                                    username=handle or name,
                                    display_name=title[:120] or name,
                                    profile_url=u,
                                    platform=platform,
                                    bio=snippet[:280] or None,
                                ),
                                "HAS_ACCOUNT",
                            )
                        )
                    except Exception:
                        pass
                if handle and handle.lower() not in seen_users and platform != "LinkedIn":
                    seen_users.add(handle.lower())
                    try:
                        out.append((Username(value=handle, platform=platform), "USES_USERNAME"))
                    except Exception:
                        pass
            else:
                if u not in seen_sites and len(seen_sites) < 10:
                    seen_sites.add(u)
                    try:
                        out.append((Website(url=u), "MENTIONED_ON"))
                    except Exception:
                        pass
                host = (urlparse(u).hostname or "").lower().removeprefix("www.")
                if host and "." in host and host not in SOCIAL_HOSTS and host not in seen_domains and len(seen_domains) < 8:
                    seen_domains.add(host)
                    try:
                        out.append((Domain(domain=host), "RELATED_DOMAIN"))
                    except Exception:
                        pass

        out.append(
            (
                Finding(
                    finding_id=f"person-web-{abs(hash(name.lower())) % 10_000_000}",
                    title=(
                        f"Person OSINT ({name}): {len(seen_social)} social, "
                        f"{len(seen_orgs)} org(s), {len(seen_locs)} location(s), "
                        f"{len(seen_emails)} email(s), {len(seen_sites)} web"
                    )[:160],
                    severity="Medium" if (seen_social or seen_emails or seen_orgs) else "Info",
                    status="Info",
                    source="Person Web OSINT",
                ),
                "HAS_SUMMARY",
            )
        )
        return out


InputType = IndividualToWebPresence.InputType
OutputType = IndividualToWebPresence.OutputType
