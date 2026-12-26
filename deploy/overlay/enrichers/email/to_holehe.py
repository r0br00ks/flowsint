"""Email -> Registered Accounts across 120+ platforms via Holehe (Kali Arsenal bridge)."""

from typing import Any, Dict, List

from flowsint_enrichers.kali_client import run_kali_tool
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.email import Email
from flowsint_types.finding import Finding
from flowsint_types.social_account import SocialAccount


@flowsint_enricher
class EmailToHolehe(FetchEnricher):
    """[Kali Arsenal / Holehe] Checks whether an email address is registered across 120+ websites and social platforms (Instagram, X, Spotify, Adobe, Amazon, etc.) without alerting the target."""

    InputType = Email
    OutputType = SocialAccount
    RELATIONSHIP = "REGISTERED_ON"
    SOURCE = "Kali Holehe"

    @classmethod
    def name(cls) -> str:
        return "email_to_holehe"

    @classmethod
    def category(cls) -> str:
        return "Email"

    @classmethod
    def key(cls) -> str:
        return "email"

    def label_of(self, item: Email) -> str:
        return item.email

    async def fetch(self, item: Email) -> Dict[str, Any]:
        res = await run_kali_tool("holehe", item.email, timeout=70.0)
        sites = (res.get("parsed") or {}).get("sites") or []
        return {"email": item.email, "sites": sites}

    def build(self, item: Email, data: Dict[str, Any]) -> List[Any]:
        email = data.get("email") or item.email
        sites = data.get("sites") or []
        out: List[Any] = []
        for site in sites[:40]:
            platform = site.split(".")[0].capitalize()
            try:
                out.append(
                    (
                        SocialAccount(
                            username=email,
                            display_name=f"{email} ({site})",
                            profile_url=f"https://{site}",
                            platform=platform,
                        ),
                        "REGISTERED_ON",
                    )
                )
            except Exception:
                pass
        out.append(
            (
                Finding(
                    finding_id=f"holehe-{abs(hash(email.lower())) % 10_000_000}",
                    title=f"Holehe ({email}): confirmed on {len(sites)} platform(s)"[:160],
                    severity="Medium" if sites else "Info",
                    status="Info",
                    source="Kali Holehe",
                ),
                "HAS_SUMMARY",
            )
        )
        return out


InputType = EmailToHolehe.InputType
OutputType = EmailToHolehe.OutputType
