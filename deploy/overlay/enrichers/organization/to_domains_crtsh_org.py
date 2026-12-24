"""crt.sh certificate search: the domains a certificate registered under an organization's name covers.

https://crt.sh/?O=ORG&output=json returns every logged certificate whose Organization field matches
the name; its ``name_value`` (and ``common_name``) fields carry the covered hostnames. Wildcards and
email-style entries are stripped, hostnames are validated, duplicates are dropped and the result is
capped. Free and keyless; this is a different crt.sh pivot from the subdomain lookup in the
upstream domain_to_subdomains enricher (which searches ``q=%.<domain>``).
"""

from typing import Any, Dict, List

from flowsint_core.core.logger import Logger
from flowsint_core.utils import is_valid_domain
from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain
from flowsint_types.organization import Organization

API = "https://crt.sh/"
# crt.sh is a shared, occasionally slow service; one call every 2 s is polite.
LIMIT = oh.RateLimiter(2.0)

PARAMS = [
    {
        "name": "max_results",
        "type": "string",
        "description": "Return at most this many domains (1-1000).",
        "required": False,
        "default": "100",
    },
]
MAX_RESULTS = 1000


def _clean_hostname(value: str) -> str:
    """Lowercase a hostname and drop a leading wildcard, trailing dot and any email local part."""
    v = str(value).strip().lower().rstrip(".")
    if "@" in v:
        v = v.split("@", 1)[-1]
    while v.startswith("*."):
        v = v[2:]
    return v


def domains_of(data: Any, max_results: int) -> List[str]:
    """Validated, de-duplicated hostnames from a crt.sh JSON array, capped at ``max_results``."""
    if not isinstance(data, list):
        return []
    out: List[str] = []
    seen: set = set()
    for entry in data:
        if not isinstance(entry, dict):
            continue
        for field in ("name_value", "common_name"):
            raw = entry.get(field)
            values = raw.split("\n") if isinstance(raw, str) else (raw if isinstance(raw, list) else [])
            for value in values:
                host = _clean_hostname(value)
                if host and host not in seen and is_valid_domain(host):
                    seen.add(host)
                    out.append(host)
                    if len(out) >= max_results:
                        return out
    return out


@flowsint_enricher
class OrganizationToDomainsCrtshOrg(FetchEnricher):
    """[crt.sh] Domains covered by certificates registered under an organization's name. Free and keyless."""

    InputType = Organization
    OutputType = Domain
    RELATIONSHIP = "HAS_DOMAIN"
    SOURCE = "crt.sh (org)"

    @classmethod
    def name(cls) -> str:
        return "organization_to_domains_crtsh_org"

    @classmethod
    def category(cls) -> str:
        return "Organization"

    @classmethod
    def key(cls) -> str:
        return "name"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return list(PARAMS)

    def target_of(self, item) -> str:
        name = item.name
        if isinstance(name, dict):  # Organization accepts a dict when it comes from a JSON import
            name = name.get("name") or name.get("nom_complet") or ""
        return str(name).strip()

    def label_of(self, item) -> str:
        return self.target_of(item)

    async def fetch(self, item) -> Dict[str, Any]:
        name = self.target_of(item)
        if not name:
            raise oh.SourceError("the organization has no name to search certificates for")
        max_results = min(max(1, int(float(self.params.get("max_results") or 100))), MAX_RESULTS)
        await LIMIT.wait()
        data = await oh.get_json(API, params={"O": name, "output": "json"}, timeout=60.0)
        if not isinstance(data, list):
            raise oh.SourceError("crt.sh answered something that is not a certificate list")
        return {"domains": domains_of(data, max_results)}

    def build(self, item, data: Dict[str, Any]) -> List[Domain]:
        out: List[Domain] = []
        for domain in data.get("domains") or []:
            try:
                out.append(Domain(domain=domain))
            except Exception:
                continue  # a hostname the type refuses is dropped
        if not out and data.get("domains"):
            Logger.warn(self.sketch_id, {"message": f"[crt.sh (org)] no valid domains for {self.label_of(item)}"})
        return out


InputType = OrganizationToDomainsCrtshOrg.InputType
OutputType = OrganizationToDomainsCrtshOrg.OutputType
