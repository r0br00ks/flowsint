"""CVE -> exposed public hosts via ZoomEye API (ZOOMEYE_API_KEY)."""

import re
from typing import Any, Dict, List

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.cve import Cve
from flowsint_types.ip import Ip

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)
MAX_HOSTS = 50


@flowsint_enricher
class CveToHostsZoomEye(FetchEnricher):
    """[ZoomEye] Public hosts indexed as matching a CVE via ZoomEye host search (passive index lookup; requires ZOOMEYE_API_KEY)."""

    InputType = Cve
    OutputType = Ip
    RELATIONSHIP = "EXPOSED_ON"
    SOURCE = "ZoomEye"

    @classmethod
    def name(cls) -> str:
        return "cve_to_hosts_zoomeye"

    @classmethod
    def category(cls) -> str:
        return "Cve"

    @classmethod
    def key(cls) -> str:
        return "cve_id"

    def label_of(self, item: Cve) -> str:
        return (item.cve_id or "").upper()

    async def fetch(self, item: Cve) -> Dict[str, Any]:
        cid = (item.cve_id or "").strip().upper()
        if not CVE_RE.match(cid):
            raise oh.SourceError(f"Invalid CVE identifier: {cid!r}")
        key = oh.env("ZOOMEYE_API_KEY")
        if not key:
            raise oh.SourceError("ZOOMEYE_API_KEY is not set on this container")
        r = await oh.get(
            "https://api.zoomeye.ai/host/search",
            params={"query": f'cve:"{cid}"', "page": 1},
            headers={"API-KEY": key},
            ok=(200, 401, 403, 404),
        )
        if r.status_code in (401, 403):
            raise oh.SourceError(f"ZoomEye rejected CVE search (HTTP {r.status_code}).")
        if r.status_code == 404:
            return {"matches": []}
        return r.json()

    def build(self, item: Cve, data: Dict[str, Any]) -> List[Ip]:
        out: List[Ip] = []
        seen = set()
        for m in (data.get("matches") or [])[: MAX_HOSTS * 2]:
            if not isinstance(m, dict):
                continue
            addr = str(m.get("ip") or "").strip()
            if not addr or addr in seen:
                continue
            seen.add(addr)
            out.append(Ip(address=addr))
            if len(out) >= MAX_HOSTS:
                break
        return out


InputType = CveToHostsZoomEye.InputType
OutputType = CveToHostsZoomEye.OutputType
