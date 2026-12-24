"""Hudson Rock infostealer exposure by domain (Cavalier public endpoint, keyless).

Hudson Rock's Cavalier API exposes a keyless, public ``search-by-domain`` endpoint that reports, for
a given domain, how many employee and end-user machines have been seen in infostealer logs, how many
third-party (supply-chain) exposures exist, and the total number of stealer logs. One aggregate
``Finding`` is emitted per domain with those counts — **never** a password, credential string, or raw
exposure record. If the response carries email addresses they are masked (``j***@example.com``) and
capped, otherwise only the counts are emitted.

ACTIVE: it sends the target domain to a third party, so it runs only when the ``authorized`` parameter
is ``yes`` (the same gate as the nmap / security-header / WhatsMyName enrichers).

Behaviour rules:

* the domain is strictly validated (ASCII dotted domain name, no scheme / IP / port / userinfo /
  unicode) before any URL is built.
* a 404, 429, 5xx or timeout is *unknown* (the call fails and nothing is emitted) — never reported as
  a clean domain. A genuine 200 whose aggregate counts are all zero is a clean domain and emits
  nothing. A 200 with a shape that carries no recognisable counts is also *unknown* (a mis-parse, not
  a clean answer).
* the ``finding_id`` is stable: ``hudsonrock-infostealer-<sha256(source|domain|kind)[:16]>``, so a
  re-run merges on the same node and a severity/title change never duplicates it.

RISKS
~~~~~

* **The exact Cavalier response shape is not pinned.** The parser reads several candidate key names
  per count (``total_*`` plus fallbacks) so a key rename does not silently zero the counts, but a
  wholly new schema would be treated as unknown rather than guessed. Review against a live response
  before relying on it (this module was built offline against the documented field names).
* **No credential material is ever parsed or stored.** The response may contain individual exposure
  records; those are ignored entirely — only the aggregate counts and (masked) emails are read.
"""

import hashlib
import ipaddress
import re
from typing import Any, Dict, List, Optional

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import ActiveEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain
from flowsint_types.finding import Finding

API = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain"
SOURCE = "hudsonrock"
KIND = "infostealer"
# Keyless public endpoint; two seconds between calls is polite and stays under any implicit limit.
LIMIT = oh.RateLimiter(2.0)
# We echo at most this many masked emails, and only when the API returns them.
MAX_EMAILS = 10

# Candidate key names per aggregate count, in preference order. Cavalier has renamed fields across
# versions; reading several keeps one casing change from silently zeroing the counts.
COUNT_KEYS: Dict[str, tuple] = {
    "employees": ("total_employees", "employees_count", "employee_count"),
    "users": ("total_users", "users_count", "user_count"),
    "third_party_exposures": (
        "total_third_party_exposures",
        "third_party_exposures_count",
        "third_party_exposure_count",
    ),
    "stealers": (
        "total_stealers",
        "total_stealer_logs",
        "stealers_count",
        "stealer_count",
        "total_corporate_credentials",
    ),
}

EMAIL_KEYS = ("emails", "exposed_emails", "corporate_emails", "employee_emails")

# Strict dotted ASCII domain: each label [a-z0-9-]{1,63}, at least one dot, no leading/trailing hyphen.
_DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")


def normalize_domain(domain: Any) -> Optional[str]:
    """The lower-cased, strictly validated domain, or None when it is unsafe to send.

    Rejects anything that is not a plain ASCII dotted domain name: a scheme, an IP literal (IPv4 or
    IPv6, in any notation the resolver would read), a port, userinfo, unicode dots/digits, a
    leading/trailing dot, a double dot, or a numeric/hex final label. Used before any URL is built.
    """
    if not isinstance(domain, str) or not domain or len(domain) > 253:
        return None
    d = domain.strip().lower().rstrip(".")
    if ".." in d or ":" in d or "/" in d or "@" in d or " " in d:
        return None
    if not _DOMAIN_RE.fullmatch(d):
        return None
    try:
        ipaddress.ip_address(d)
        return None  # an IP literal, not a domain name
    except ValueError:
        pass
    if d.split(".")[-1].isdigit() or d.split(".")[-1].startswith("0x"):
        return None  # numeric/hex TLD — the resolver's shorthand for an address
    return d


def _int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _find_count(data: Dict[str, Any], keys: tuple) -> Optional[int]:
    """The first count in ``data`` (top level, then one level of nesting) matching any of ``keys``."""
    for key in keys:
        if key in data:
            n = _int(data.get(key))
            if n is not None:
                return n
    for value in data.values():
        if isinstance(value, dict):
            for key in keys:
                if key in value:
                    n = _int(value.get(key))
                    if n is not None:
                        return n
    return None


def counts_of(data: Dict[str, Any]) -> Dict[str, Optional[int]]:
    """The aggregate counts, one entry per metric, None when the API did not report it."""
    return {metric: _find_count(data, keys) for metric, keys in COUNT_KEYS.items()}


def _mask(email: str) -> str:
    """``j***@example.com`` — never the full local part."""
    local, _, domain = email.partition("@")
    if not domain:
        return "***"
    head = local[0] if local else ""
    return f"{head}***@{domain}"


def masked_emails(data: Dict[str, Any], cap: int = MAX_EMAILS) -> List[str]:
    """Masked email addresses from the response, capped; only the documented list fields are read."""
    out: List[str] = []
    seen: set = set()
    for key in EMAIL_KEYS:
        value = data.get(key)
        if not isinstance(value, list):
            continue
        for e in value:
            if not isinstance(e, str) or "@" not in e or e in seen:
                continue
            seen.add(e)
            out.append(_mask(e))
            if len(out) >= cap:
                return out
    return out


def finding_id_for(domain: str) -> str:
    """Stable id: ``hudsonrock-infostealer-<sha256(source|domain|kind)[:16]>``."""
    digest = hashlib.sha256(f"{SOURCE}|{domain}|{KIND}".encode("utf-8")).hexdigest()
    return f"{SOURCE}-{KIND}-{digest[:16]}"


def severity_of(counts: Dict[str, Optional[int]]) -> str:
    if (counts.get("stealers") or 0) > 0:
        return "High"
    return "Medium"


@flowsint_enricher
class DomainToInfostealerHudsonrock(ActiveEnricher):
    """[Hudson Rock] Infostealer-log exposure for a domain from the keyless Cavalier search-by-domain endpoint: aggregate employee/user/third-party/stealer counts, never credentials. ACTIVE: it sends the target domain to a third party, so it only runs when authorized is set to yes."""

    InputType = Domain
    OutputType = Finding
    RELATIONSHIP = "HAS_FINDING"
    SOURCE = "Hudson Rock"

    @classmethod
    def name(cls) -> str:
        return "domain_to_infostealer_hudsonrock"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return [cls.authorized_param()]

    def label_of(self, item) -> str:
        return str(item.domain)

    async def fetch(self, item) -> Dict[str, Any]:
        self.require_authorized()
        domain = normalize_domain(getattr(item, "domain", ""))
        if not domain:
            raise oh.SourceError(f"invalid domain {str(getattr(item, 'domain', ''))!r}")
        await LIMIT.wait()
        data = await oh.get_json(API, params={"domain": domain}, timeout=30.0, follow_redirects=False)
        if not isinstance(data, dict):
            raise oh.SourceError("Hudson Rock answered something that is not an object")
        counts = counts_of(data)
        if all(c is None for c in counts.values()):
            # A 200 with no recognisable counts is a mis-parse, not a clean domain.
            raise oh.SourceError("Hudson Rock answered an unrecognised shape (no aggregate counts)")
        return {"domain": domain, "counts": counts, "emails": masked_emails(data)}

    def build(self, item, data: Dict[str, Any]) -> List[Finding]:
        counts = data.get("counts") or {}
        if not any((c or 0) > 0 for c in counts.values()):
            return []  # a genuine 200 with all-zero counts is a clean domain, not a finding
        domain = data["domain"]
        stealers = counts.get("stealers") or 0
        return [
            Finding(
                finding_id=finding_id_for(domain),
                title=f"Infostealer exposure for {domain}: {stealers} stealer log(s)",
                severity=severity_of(counts),
                status="Active",
                component=domain,
                url=f"{API}?domain={domain}",
                source="Hudson Rock (Cavalier)",
                employees=counts.get("employees"),
                users=counts.get("users"),
                third_party_exposures=counts.get("third_party_exposures"),
                total_stealers=counts.get("stealers"),
                masked_emails=data.get("emails") or None,
            )
        ]


InputType = DomainToInfostealerHudsonrock.InputType
OutputType = DomainToInfostealerHudsonrock.OutputType
