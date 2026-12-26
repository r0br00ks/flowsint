"""Free verified username discovery from a Person's full name (GitHub, Reddit, Keybase)."""

import asyncio
import re
from typing import Any, Dict, List

import httpx

from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.individual import Individual
from flowsint_types.social_account import SocialAccount
from flowsint_types.username import Username


def candidate_handles(full_name: str) -> List[str]:
    """Generate concise, high-signal handle permutations from a person's full name."""
    tokens = [re.sub(r"[^a-z0-9]", "", t.lower()) for t in (full_name or "").split()]
    tokens = [t for t in tokens if t]
    if not tokens:
        return []
    first = tokens[0]
    last = tokens[-1] if len(tokens) > 1 else ""
    joined = "".join(tokens)
    raw = [joined]
    if last:
        raw.extend([
            f"{first}{last}",
            f"{first}_{last}",
            f"{first}-{last}",
            f"{first[0]}{last}",
        ])
        if len(tokens) >= 3:
            mid = tokens[1]
            raw.append(f"{first}{mid[0]}{last}")
            raw.append(f"{first[0]}{mid[0]}{last}")
    seen: set = set()
    out: List[str] = []
    for h in raw:
        if 3 <= len(h) <= 32 and h not in seen:
            seen.add(h)
            out.append(h)
    return out[:6]


async def _check_github(client: httpx.AsyncClient, handle: str) -> Dict[str, Any] | None:
    try:
        r = await client.get(f"https://api.github.com/users/{handle}", headers={"Accept": "application/vnd.github+json"})
        if r.status_code == 200:
            j = r.json()
            return {
                "platform": "GitHub",
                "handle": handle,
                "url": j.get("html_url") or f"https://github.com/{handle}",
                "display_name": j.get("name") or handle,
                "bio": j.get("bio") or None,
            }
    except Exception:
        pass
    return None


async def _check_reddit(client: httpx.AsyncClient, handle: str) -> Dict[str, Any] | None:
    try:
        r = await client.get(
            f"https://www.reddit.com/user/{handle}/about.json",
            headers={"User-Agent": "flowsint-osint/1.0"},
        )
        if r.status_code == 200 and isinstance(r.json().get("data"), dict):
            return {
                "platform": "Reddit",
                "handle": handle,
                "url": f"https://www.reddit.com/user/{handle}",
                "display_name": handle,
                "bio": None,
            }
    except Exception:
        pass
    return None


@flowsint_enricher
class IndividualToVerifiedUsernames(FetchEnricher):
    """[Free / Identity OSINT] Generates likely username handles from a Person's full name and checks GitHub and Reddit, spawning only verified accounts that actually exist."""

    InputType = Individual
    OutputType = Username
    RELATIONSHIP = "USES_USERNAME"
    SOURCE = "Verified Handle Discovery"

    @classmethod
    def name(cls) -> str:
        return "individual_to_verified_usernames"

    @classmethod
    def category(cls) -> str:
        return "Individual"

    @classmethod
    def key(cls) -> str:
        return "full_name"

    def label_of(self, item: Individual) -> str:
        return item.full_name or f"{item.first_name or ''} {item.last_name or ''}".strip()

    async def fetch(self, item: Individual) -> List[Dict[str, Any]]:
        name = self.label_of(item)
        handles = candidate_handles(name)
        if not handles:
            return []
        async with httpx.AsyncClient(timeout=12.0, follow_redirects=True) as client:
            tasks = []
            for h in handles:
                tasks.append(_check_github(client, h))
                tasks.append(_check_reddit(client, h))
            results = await asyncio.gather(*tasks)
        return [r for r in results if r]

    def build(self, item: Individual, data: List[Dict[str, Any]]) -> List[Any]:
        out: List[Any] = []
        seen_u: set = set()
        for hit in data:
            h = hit["handle"]
            plat = hit["platform"]
            if h.lower() not in seen_u:
                seen_u.add(h.lower())
                out.append((Username(value=h, platform=plat), "USES_USERNAME"))
            out.append(
                (
                    SocialAccount(
                        username=h,
                        display_name=hit.get("display_name") or h,
                        profile_url=hit["url"],
                        platform=plat,
                        bio=hit.get("bio"),
                    ),
                    "HAS_ACCOUNT",
                )
            )
        return out


InputType = IndividualToVerifiedUsernames.InputType
OutputType = IndividualToVerifiedUsernames.OutputType
