"""Domain -> Registered Lookalike Domains via dnstwist (Kali Arsenal bridge)."""

from typing import Any, Dict, List

from flowsint_enrichers.kali_client import run_kali_tool
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain
from flowsint_types.finding import Finding


@flowsint_enricher
class DomainToKaliDnstwist(FetchEnricher):
    """[Kali Arsenal / dnstwist] Finds registered typosquatting and homograph lookalike domains using the shared Kali Arsenal container."""

    InputType = Domain
    OutputType = Domain
    RELATIONSHIP = "LOOKALIKE_DOMAIN"
    SOURCE = "Kali dnstwist"

    @classmethod
    def name(cls) -> str:
        return "domain_to_kali_dnstwist"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    def label_of(self, item: Domain) -> str:
        return item.domain

    async def fetch(self, item: Domain) -> Dict[str, Any]:
        res = await run_kali_tool("dnstwist", item.domain, timeout=95.0)
        items = res.get("parsed") or []
        return {"domain": item.domain, "items": items if isinstance(items, list) else []}

    def build(self, item: Domain, data: Dict[str, Any]) -> List[Any]:
        root = (data.get("domain") or item.domain).lower()
        items = data.get("items") or []
        out: List[Any] = []
        seen = {root}
        for row in items:
            if not isinstance(row, dict):
                continue
            d = str(row.get("domain") or "").strip().lower()
            if d and d not in seen and len(seen) <= 25:
                seen.add(d)
                try:
                    out.append((Domain(domain=d), "LOOKALIKE_DOMAIN"))
                except Exception:
                    pass
        out.append(
            (
                Finding(
                    finding_id=f"dnstwist-{abs(hash(root)) % 10_000_000}",
                    title=f"Kali dnstwist ({root}): {len(seen) - 1} registered lookalike domain(s)"[:160],
                    severity="Medium" if len(seen) > 1 else "Info",
                    status="Info",
                    source="Kali dnstwist",
                ),
                "HAS_SUMMARY",
            )
        )
        return out


InputType = DomainToKaliDnstwist.InputType
OutputType = DomainToKaliDnstwist.OutputType
