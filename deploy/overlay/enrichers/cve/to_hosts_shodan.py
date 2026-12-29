"""CVE -> exposed public hosts via Shodan vuln: search API (paid Shodan API key)."""

import re
from typing import Any, Dict, List

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.exposure_helpers import (
    MAX_HOSTS_CAP,
    build_ip_kwargs,
    build_shodan_query,
    extract_shodan_fields,
    parse_max_pages,
)
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.cve import Cve
from flowsint_types.ip import Ip

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)

PARAMS = [
    {
        "name": "max_pages",
        "type": "string",
        "description": "Number of Shodan result pages to fetch (default 1, max 5).",
        "required": False,
        "default": "1",
    },
    {
        "name": "country",
        "type": "string",
        "description": "Optional 2-letter ISO country filter (e.g. US, DE).",
        "required": False,
        "default": "",
    },
    {
        "name": "port",
        "type": "string",
        "description": "Optional TCP/UDP port filter (e.g. 443, 22).",
        "required": False,
        "default": "",
    },
    {
        "name": "extra_query",
        "type": "string",
        "description": "Optional free-form Shodan dork filters (e.g. org:\"Acme\" product:\"nginx\").",
        "required": False,
        "default": "",
    },
]


@flowsint_enricher
class CveToHostsShodan(FetchEnricher):
    """[Shodan] Public hosts indexed as matching a CVE via Shodan's vuln: search (ParamsEnricher: max_pages, country, port, extra_query; requires paid SHODAN_API_KEY)."""

    InputType = Cve
    OutputType = Ip
    RELATIONSHIP = "EXPOSED_ON"
    SOURCE = "Shodan"

    @classmethod
    def name(cls) -> str:
        return "cve_to_hosts_shodan"

    @classmethod
    def category(cls) -> str:
        return "Cve"

    @classmethod
    def key(cls) -> str:
        return "cve_id"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return list(PARAMS)

    def label_of(self, item: Cve) -> str:
        return (item.cve_id or "").upper()

    async def fetch(self, item: Cve) -> Dict[str, Any]:
        cid = (item.cve_id or "").strip().upper()
        if not CVE_RE.match(cid):
            raise oh.SourceError(f"Invalid CVE identifier: {cid!r}")
        key = oh.env("SHODAN_API_KEY")
        if not key:
            raise oh.SourceError("SHODAN_API_KEY is not set on this container")

        params = getattr(self, "params", None) or {}
        max_pages = parse_max_pages(params.get("max_pages"), default=1, maximum=5)
        query = build_shodan_query(
            f"vuln:{cid}",
            country=params.get("country", ""),
            port=params.get("port", ""),
            extra_query=params.get("extra_query", ""),
        )

        matches: List[Dict[str, Any]] = []
        total = 0
        for page in range(1, max_pages + 1):
            r = await oh.get(
                "https://api.shodan.io/shodan/host/search",
                params={"key": key, "query": query, "page": page},
                ok=(200, 401, 403, 404),
            )
            if r.status_code in (401, 403):
                raise oh.SourceError(f"Shodan rejected vuln: search (HTTP {r.status_code}); paid API plan required.")
            if r.status_code == 404:
                break
            body = r.json() if hasattr(r, "json") else {}
            if page == 1:
                total = int(body.get("total") or 0)
            page_matches = body.get("matches") or []
            if not page_matches:
                break
            matches.extend(page_matches)
            if total and len(matches) >= total:
                break
        return {"matches": matches, "total": total, "query": query}

    def build(self, item: Cve, data: Dict[str, Any]) -> List[Ip]:
        cid = (item.cve_id or "").strip().upper()
        out: List[Ip] = []
        seen = set()
        for m in (data.get("matches") or [])[: MAX_HOSTS_CAP * 2]:
            if not isinstance(m, dict):
                continue
            fields = extract_shodan_fields(m)
            addr = fields["address"]
            if not addr or addr in seen:
                continue
            seen.add(addr)
            kwargs = build_ip_kwargs(fields, source="Shodan", finding_type="vulnerable_host", context_label=cid)
            if cid:
                kwargs["cve"] = cid
            try:
                out.append(Ip(**kwargs))
            except Exception:
                continue
            if len(out) >= MAX_HOSTS_CAP:
                break
        return out


InputType = CveToHostsShodan.InputType
OutputType = CveToHostsShodan.OutputType
