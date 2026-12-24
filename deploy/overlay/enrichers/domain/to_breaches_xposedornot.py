"""XposedOrNot domain breach lookup: which known data breaches exposed a domain's accounts.

https://api.xposedornot.com/v1/breaches?domain=D is free and needs no key. The response carries the
breaches under ``ExposedBreaches.breaches_details`` (the API also documents ``exposedBreaches``; the
parser accepts either shape, plus a bare list). Each breach becomes a Breach node — the same type the
upstream email_to_breaches (HIBP) enricher emits — keyed on the breach name so a re-run merges.
"""

from typing import Any, Dict, List, Optional

from flowsint_core.core.logger import Logger
from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.breach import Breach
from flowsint_types.domain import Domain

API = "https://api.xposedornot.com/v1/breaches"
# Public, keyless API: one call every 2 s is polite and stays well under any implicit limit.
LIMIT = oh.RateLimiter(2.0)
MAX_BREACHES = 100


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def breach_records(data: Any) -> List[Dict[str, Any]]:
    """Extract the list of breach objects from an XposedOrNot response, tolerating several shapes.

    The API documents ``exposedBreaches``; live responses wrap the list in
    ``ExposedBreaches.breaches_details``. Both are accepted, plus a bare list, so one key casing
    change upstream does not silently drop every breach.
    """
    if isinstance(data, list):
        return [d for d in data if isinstance(d, dict)]
    if not isinstance(data, dict):
        return []
    for key in ("exposedBreaches", "ExposedBreaches", "breaches"):
        value = data.get(key)
        if isinstance(value, list):
            return [d for d in value if isinstance(d, dict)]
        if isinstance(value, dict):
            details = value.get("breaches_details") or value.get("details") or value.get("breaches")
            if isinstance(details, list):
                return [d for d in details if isinstance(d, dict)]
    return []


def breach_of(record: Dict[str, Any]) -> Optional[Breach]:
    """One XposedOrNot breach object as a Breach, or None when it carries no name."""
    name = str(record.get("breach") or record.get("name") or "").strip()
    if not name:
        return None
    return Breach(
        name=name,
        domain=record.get("domain") or None,
        breachdate=record.get("xposed_date") or record.get("breach_date") or None,
        pwncount=_int(record.get("xposed_records") or record.get("records")),
        description=record.get("details") or None,
        logopath=record.get("logo") or None,
        source="XposedOrNot",
        industry=record.get("industry"),
        password_risk=record.get("password_risk"),
        xposed_data=record.get("xposed_data"),
    )


def _int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


@flowsint_enricher
class DomainToBreachesXposedornot(FetchEnricher):
    """[XposedOrNot] Data breaches whose leaked accounts include this domain's email addresses, from the free XposedOrNot API. No key needed."""

    InputType = Domain
    OutputType = Breach
    RELATIONSHIP = "HAS_BREACH"
    SOURCE = "XposedOrNot"

    @classmethod
    def name(cls) -> str:
        return "domain_to_breaches_xposedornot"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    def label_of(self, item) -> str:
        return item.domain

    async def fetch(self, item) -> Dict[str, Any]:
        await LIMIT.wait()
        data = await oh.get_json(API, params={"domain": item.domain.lower()}, timeout=30.0)
        records = breach_records(data)
        if not records and not isinstance(data, (dict, list)):
            raise oh.SourceError("XposedOrNot answered something that is not a breach response")
        return {"records": records[:MAX_BREACHES]}

    def build(self, item, data: Dict[str, Any]) -> List[Breach]:
        out: List[Breach] = []
        seen: set = set()
        for record in data.get("records") or []:
            try:
                breach = breach_of(record)
            except Exception as e:  # one malformed record must not lose the others
                Logger.warn(self.sketch_id, {"message": f"[XposedOrNot] skipped a record for {self.label_of(item)}: {e}"})
                continue
            if breach is None or breach.name in seen:
                continue
            seen.add(breach.name)
            out.append(breach)
        return out


InputType = DomainToBreachesXposedornot.InputType
OutputType = DomainToBreachesXposedornot.OutputType
