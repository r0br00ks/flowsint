from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain
from flowsint_types.finding import Finding
from flowsint_types.whois import Whois


def _vcard(entity: Dict[str, Any], field: str) -> Optional[str]:
    for row in (entity.get("vcardArray") or [None, []])[1]:
        if row and row[0] == field:
            return str(row[3])
    return None


@flowsint_enricher
class DomainToWhoisRdap(FetchEnricher):
    """[RDAP] Registration data of a domain from its registry: registrar, dates, status, name servers. Works for privacy-protected domains, where the classic WHOIS enricher fails."""

    InputType = Domain
    OutputType = Whois
    RELATIONSHIP = "HAS_REGISTRATION"
    SOURCE = "RDAP"

    @classmethod
    def name(cls) -> str:
        return "domain_to_whois_rdap"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    def label_of(self, item) -> str:
        return item.domain

    async def fetch(self, item) -> Dict[str, Any]:
        return await oh.get_json(f"https://rdap.org/domain/{item.domain}")

    def build(self, item, data: Dict[str, Any]) -> List[Whois]:
        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events") or []}
        registrar = None
        for e in data.get("entities") or []:
            if "registrar" in (e.get("roles") or []):
                registrar = _vcard(e, "fn")
        ns = [n.get("ldhName", "").lower() for n in data.get("nameservers") or []]
        return [
            Whois(
                domain=Domain(domain=item.domain),
                registry_domain_id=data.get("handle"),
                registrar=registrar,
                creation_date=events.get("registration"),
                expiration_date=events.get("expiration"),
                last_changed=events.get("last changed"),
                status=", ".join(data.get("status") or []) or None,
                nameservers=", ".join(n for n in ns if n) or None,
                source="RDAP",
            )
        ]

    def postprocess(self, results: List[Dict[str, Any]], input_data: Optional[List[Domain]] = None) -> List[Whois]:
        out = super().postprocess(results, input_data)
        now = datetime.now(timezone.utc)
        for row in results:
            item = row["item"]
            data = row["data"] or {}
            d = item.domain.lower()
            statuses = [str(s) for s in (data.get("status") or [])]
            if statuses and not any("transferprohibited" in s.lower().replace(" ", "") for s in statuses):
                f = Finding(
                    finding_id=f"rdap-nolock-{d}",
                    title=f"No registrar transfer lock on {d}",
                    severity="Low",
                    component=d,
                    source="RDAP",
                )
                self.create_node(f)
                self.create_relationship(item, f, "HAS_FINDING")
            events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events") or []}
            exp_raw = events.get("expiration")
            if isinstance(exp_raw, str) and exp_raw:
                try:
                    exp = datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
                    if exp.tzinfo is None:
                        exp = exp.replace(tzinfo=timezone.utc)
                    days = (exp - now).days
                    if -3650 < days < 30:
                        f = Finding(
                            finding_id=f"rdap-expiry-{d}",
                            title=f"Domain expires in {days} days: {d}" if days >= 0 else f"Domain expired {-days} days ago: {d}",
                            severity="Medium",
                            component=d,
                            source="RDAP",
                        )
                        self.create_node(f)
                        self.create_relationship(item, f, "HAS_FINDING")
                except ValueError:
                    pass
        return out


InputType = DomainToWhoisRdap.InputType
OutputType = DomainToWhoisRdap.OutputType
