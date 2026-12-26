"""Maltego-style Person OSINT: targeted search-engine dorking for an Individual via Tavily.

Runs structured public-web dorks for a person's full name (LinkedIn/professional, major social
platforms, email/contact mentions, and general web/news) and extracts typed SocialAccount,
Username, Email, Website, Domain, and Finding nodes so Flowsint can pivot automatically.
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
from flowsint_types.domain import Domain
from flowsint_types.email import Email
from flowsint_types.finding import Finding
from flowsint_types.individual import Individual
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
    """[Maltego-style Person OSINT / Tavily] Runs targeted search-engine dorks for a Person's full name across LinkedIn, social media, email/contact mentions, and public web pages, spawning SocialAccount, Username, Email, Website, and Domain nodes."""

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

        dorks = [
            f'"{name}" site:linkedin.com/in OR site:crunchbase.com',
            f'"{name}" site:instagram.com OR site:facebook.com OR site:x.com OR site:github.com OR site:youtube.com OR site:tiktok.com',
            f'"{name}" email OR "@" OR contact OR bio',
            f'"{name}"',
        ]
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
        return {"name": name, "hits": hits[:20]}

    def build(self, item: Individual, data: Dict[str, Any]) -> List[Any]:
        name = data.get("name") or _person_name(item)
        hits = data.get("hits") or []
        out: List[Any] = []
        seen_social: set = set()
        seen_users: set = set()
        seen_emails: set = set()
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
                        f"Person OSINT ({name}): {len(seen_social)} social profile(s), "
                        f"{len(seen_users)} handle(s), {len(seen_emails)} email(s), {len(seen_sites)} web mention(s)"
                    )[:160],
                    severity="Medium" if (seen_social or seen_emails) else "Info",
                    status="Info",
                    source="Person Web OSINT",
                ),
                "HAS_SUMMARY",
            )
        )
        return out


InputType = IndividualToWebPresence.InputType
OutputType = IndividualToWebPresence.OutputType
