"""Person -> Verified Email Discovery (Gravatar + XposedOrNot passive correlation)."""

import asyncio
import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple

import httpx

from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.email import Email
from flowsint_types.finding import Finding
from flowsint_types.individual import Individual

PERSONAL_DOMAINS = ["gmail.com", "hotmail.com", "outlook.com", "yahoo.com"]


def _clean_token(t: str) -> str:
    return re.sub(r"[^a-z0-9]", "", t.lower())


def candidate_emails(full_name: str, domain: Optional[str] = None) -> List[str]:
    """Generate high-signal email candidates for a person (corporate domain or major personal providers)."""
    tokens = [_clean_token(t) for t in full_name.strip().split() if _clean_token(t)]
    if not tokens:
        return []

    first = tokens[0]
    last = tokens[-1] if len(tokens) > 1 else ""
    middle = tokens[1] if len(tokens) >= 3 else ""

    locals_list: List[str] = []
    if last:
        locals_list.extend([f"{first}.{last}", f"{first}{last}", f"{first[0]}{last}", f"{first}_{last}"])
        if middle:
            locals_list.extend([f"{middle}.{last}", f"{middle}{last}", f"{first}{middle}{last}"])
    else:
        locals_list.append(first)

    # Deduplicate while preserving order
    seen_l = set()
    uniq_locals = [x for x in locals_list if x and not (x in seen_l or seen_l.add(x))]

    domains = [domain.strip().lower().removeprefix("@")] if (domain and "." in domain) else PERSONAL_DOMAINS
    out: List[str] = []
    for d in domains:
        for loc in uniq_locals:
            out.append(f"{loc}@{d}")
    return out[:20]


async def _verify_email_passive(client: httpx.AsyncClient, email: str) -> Optional[Tuple[str, List[str]]]:
    """Passively verify if an email exists via Gravatar MD5 (200) or XposedOrNot breach index."""
    signals: List[str] = []
    md5 = hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()
    try:
        r = await client.head(f"https://www.gravatar.com/avatar/{md5}?d=404", timeout=6.0)
        if r.status_code == 200:
            signals.append("Gravatar")
    except Exception:
        pass
    try:
        r2 = await client.get(f"https://api.xposedornot.com/v1/check-email/{email}", timeout=8.0)
        if r2.status_code == 200:
            body = r2.json()
            if isinstance(body, dict) and body.get("breaches"):
                signals.append("XposedOrNot")
    except Exception:
        pass
    return (email, signals) if signals else None


@flowsint_enricher
class IndividualToEmailCandidates(FetchEnricher):
    """[Passive People OSINT] Generates likely personal (Gmail/Hotmail/Outlook/Yahoo) or corporate (optional domain param) email patterns for a Person and passively verifies them via Gravatar and XposedOrNot — only spawning confirmed Email nodes."""

    InputType = Individual
    OutputType = Email
    RELATIONSHIP = "HAS_EMAIL"
    SOURCE = "Passive Email Correlation"

    @classmethod
    def name(cls) -> str:
        return "individual_to_email_candidates"

    @classmethod
    def category(cls) -> str:
        return "Individual"

    @classmethod
    def key(cls) -> str:
        return "full_name"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return [
            {
                "name": "domain",
                "type": "string",
                "description": "Optional employer/corporate domain (e.g. 4refuel.com). Leave blank to check Gmail/Hotmail/Outlook/Yahoo.",
                "default": "",
                "required": False,
            }
        ]

    def label_of(self, item: Individual) -> str:
        return item.full_name or " ".join(x for x in (item.first_name or "", item.last_name or "") if x).strip()

    async def fetch(self, item: Individual) -> Dict[str, Any]:
        name = self.label_of(item)
        domain = str((self.params or {}).get("domain") or "").strip()
        cands = candidate_emails(name, domain=domain or None)
        if not cands:
            return {"name": name, "checked": 0, "verified": []}

        sem = asyncio.Semaphore(5)

        async def _run(c: str):
            async with sem:
                return await _verify_email_passive(client, c)

        async with httpx.AsyncClient(follow_redirects=True) as client:
            res = await asyncio.gather(*[_run(c) for c in cands])

        verified = [{"email": r[0], "signals": r[1]} for r in res if r]
        return {"name": name, "checked": len(cands), "verified": verified}

    def build(self, item: Individual, data: Dict[str, Any]) -> List[Any]:
        name = data.get("name") or self.label_of(item)
        verified = data.get("verified") or []
        checked = int(data.get("checked") or 0)
        out: List[Any] = []
        for hit in verified:
            try:
                out.append((Email(email=hit["email"]), "HAS_EMAIL"))
            except Exception:
                pass
        out.append(
            (
                Finding(
                    finding_id=f"email-corr-{abs(hash(name.lower())) % 10_000_000}",
                    title=f"Email correlation ({name}): {len(verified)}/{checked} passively verified"[:160],
                    severity="Medium" if verified else "Info",
                    status="Info",
                    source="Passive Email Correlation",
                ),
                "HAS_SUMMARY",
            )
        )
        return out


InputType = IndividualToEmailCandidates.InputType
OutputType = IndividualToEmailCandidates.OutputType
