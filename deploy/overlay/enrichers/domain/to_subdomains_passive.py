import html
import re
from typing import Any, Dict, List

from flowsint_core.core.logger import Logger
from flowsint_core.utils import is_valid_domain
from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.machine_base import sub_score
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain

# RapidDNS's subdomain page can list thousands of rows; keep the parse bounded and defensive.
RAPIDDNS_MAX_ROWS = 2000
RAPIDDNS_MAX_NAMES = 1000
DEFAULT_MAX_SUBDOMAINS = 80

_TAG = re.compile(r"<[^>]+>")


def _strip_html(cell: str) -> str:
    return html.unescape(_TAG.sub(" ", cell)).strip()


@flowsint_enricher
class DomainToSubdomainsPassive(FetchEnricher):
    """[CertSpotter, HackerTarget, urlscan, Shodan, subdomain.center, RapidDNS] Subdomains from several passive sources at once (Shodan only when SHODAN_API_KEY is set on the container)."""

    InputType = Domain
    OutputType = Domain
    RELATIONSHIP = "HAS_SUBDOMAIN"
    SOURCE = "passive subdomains"

    @classmethod
    def name(cls) -> str:
        return "domain_to_subdomains_passive"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return [
            {
                "name": "max_results",
                "type": "string",
                "description": "Keep the top N highest-value subdomains (ranked by security relevance). Set 0 for unlimited.",
                "required": False,
                "default": str(DEFAULT_MAX_SUBDOMAINS),
            },
            {
                "name": "sources",
                "type": "string",
                "description": "Optional comma-separated sources to query (certspotter,hackertarget,urlscan,shodan,subdomain.center,rapiddns). Empty = all.",
                "required": False,
                "default": "",
            },
        ]

    def label_of(self, item) -> str:
        return item.domain

    async def _certspotter(self, d: str) -> List[str]:
        j = await oh.get_json("https://api.certspotter.com/v1/issuances", params={"domain": d, "include_subdomains": "true", "expand": "dns_names"})
        return [n for c in j for n in c.get("dns_names", [])]

    async def _hackertarget(self, d: str) -> List[str]:
        r = await oh.get("https://api.hackertarget.com/hostsearch/", params={"q": d})
        if r.text.lower().startswith(("error", "api count")):
            raise oh.SourceError(r.text[:80])
        return [line.split(",")[0] for line in r.text.splitlines() if "," in line]

    async def _urlscan(self, d: str) -> List[str]:
        j = await oh.get_json("https://urlscan.io/api/v1/search/", params={"q": f"domain:{d}", "size": 100})
        names = []
        for res in j.get("results", []):
            for k in ("page", "task"):
                names.append((res.get(k) or {}).get("domain", ""))
        return names

    async def _shodan(self, d: str) -> List[str]:
        key = oh.env("SHODAN_API_KEY")
        if not key:
            return []
        j = await oh.get_json(f"https://api.shodan.io/dns/domain/{d}", params={"key": key})
        return [f"{s}.{d}" for s in j.get("subdomains", []) if s and s != "*" and not s.startswith("_")]

    async def _subdomaincenter(self, d: str) -> List[str]:
        j = await oh.get_json("https://api.subdomain.center/", params={"domain": d})
        if not isinstance(j, list):
            raise oh.SourceError("subdomain.center answered something that is not a list")
        return [str(s).strip() for s in j if isinstance(s, str)]

    async def _rapiddns(self, d: str) -> List[str]:
        r = await oh.get(f"https://rapiddns.io/subdomain/{d}", params={"full": "1"}, timeout=30.0)
        names: List[str] = []
        seen: set = set()
        for row in re.findall(r"<tr[^>]*>(.*?)</tr>", r.text, re.I | re.S)[:RAPIDDNS_MAX_ROWS]:
            cells = re.findall(r"<td[^>]*>(.*?)</td>", row, re.I | re.S)
            if not cells:
                continue
            val = _strip_html(cells[0]).lower().rstrip(".")
            if val and val not in seen and is_valid_domain(val):
                seen.add(val)
                names.append(val)
        return names[:RAPIDDNS_MAX_NAMES]

    async def fetch(self, item) -> Dict[str, List[str]]:
        d = item.domain.lower()
        raw_sources = str(self.params.get("sources") or "").strip()
        allowed = {s.strip().lower() for s in raw_sources.split(",") if s.strip()} if raw_sources else None
        found: Dict[str, List[str]] = {}
        for label, fn in (
            ("certspotter", self._certspotter),
            ("hackertarget", self._hackertarget),
            ("urlscan", self._urlscan),
            ("shodan", self._shodan),
            ("subdomain.center", self._subdomaincenter),
            ("rapiddns", self._rapiddns),
        ):
            if allowed is not None and label.lower() not in allowed:
                continue
            try:
                for n in await fn(d):
                    n = n.strip().lower().lstrip("*.")
                    if n and n != d and n.endswith("." + d) and is_valid_domain(n):
                        found.setdefault(n, []).append(label)
            except Exception as e:  # one source down must not hide the others
                Logger.warn(self.sketch_id, {"message": f"[passive subdomains] {label} failed for {d}: {e}"})
        return found

    def build(self, item, data: Dict[str, List[str]]) -> List[Domain]:
        names = sorted(data)
        try:
            limit = int(float(self.params.get("max_results") or DEFAULT_MAX_SUBDOMAINS))
        except (TypeError, ValueError):
            limit = DEFAULT_MAX_SUBDOMAINS
        if limit > 0 and len(names) > limit:
            total = len(names)
            names = sorted(names, key=lambda n: (-sub_score(n), n))[:limit]
            self.log_graph_message(
                f"{item.domain}: {total} passive subdomains found; keeping top {limit} by security relevance (set max_results=0 for all)."
            )
        return [Domain(domain=n) for n in names]


InputType = DomainToSubdomainsPassive.InputType
OutputType = DomainToSubdomainsPassive.OutputType
