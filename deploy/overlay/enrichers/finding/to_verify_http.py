"""Active HTTP(S) verification for domains/URLs referenced by a Finding (authorization-gated)."""

import asyncio
from typing import Any, Dict, List
from urllib.parse import urlparse

import httpx

from flowsint_enrichers.finding.to_entities import extract_finding_entities
from flowsint_enrichers.osint_base import ActiveEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.finding import Finding
from flowsint_types.website import Website


async def _probe_url(client: httpx.AsyncClient, url: str) -> Dict[str, Any]:
    try:
        r = await client.get(url, follow_redirects=True)
        return {
            "url": url,
            "final_url": str(r.url),
            "status": r.status_code,
            "server": r.headers.get("server") or "",
            "title_hint": r.headers.get("x-powered-by") or "",
            "reachable": True,
        }
    except Exception as e:
        return {"url": url, "reachable": False, "error": f"{type(e).__name__}: {str(e)[:80]}"}


@flowsint_enricher
class FindingToVerifyHttp(ActiveEnricher):
    """[Finding Pivot / Active] Sends lightweight HTTP(S) GET probes to URLs or domains referenced in a Finding to verify live reachability, HTTP status, redirects, and server headers. Requires authorized=yes."""

    InputType = Finding
    OutputType = Website
    RELATIONSHIP = "VERIFIED_ENDPOINT"
    SOURCE = "Active HTTP Verify"

    @classmethod
    def name(cls) -> str:
        return "finding_to_verify_http"

    @classmethod
    def category(cls) -> str:
        return "Finding"

    @classmethod
    def key(cls) -> str:
        return "finding_id"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return [
            cls.authorized_param(),
            {
                "name": "max_targets",
                "type": "string",
                "description": "Probe at most this many URLs/domains from the finding.",
                "required": False,
                "default": "10",
            },
        ]

    def label_of(self, item: Finding) -> str:
        return item.title or item.finding_id

    async def fetch(self, item: Finding) -> List[Dict[str, Any]]:
        self.require_authorized()
        cap = max(1, min(30, int(float(self.params.get("max_targets") or 10))))
        extracted = extract_finding_entities(item)
        targets: List[str] = []
        seen_hosts: set = set()
        for u in extracted["urls"]:
            host = (urlparse(u).hostname or "").lower()
            if host and host not in seen_hosts:
                seen_hosts.add(host)
                targets.append(u)
        for d in extracted["domains"]:
            if d.lower() not in seen_hosts:
                seen_hosts.add(d.lower())
                targets.append(f"https://{d}")
        targets = targets[:cap]
        if not targets:
            return []
        async with httpx.AsyncClient(timeout=12.0, verify=False) as client:
            return list(await asyncio.gather(*[_probe_url(client, u) for u in targets]))

    def build(self, item: Finding, data: List[Dict[str, Any]]) -> List[Any]:
        out: List[Any] = []
        live_summary: List[str] = []
        for r in data:
            if r.get("reachable"):
                final_url = r["final_url"]
                status = r["status"]
                srv = r.get("server") or "unknown"
                live_summary.append(f"{final_url} ({status}, {srv})")
                try:
                    out.append((Website(url=final_url), "VERIFIED_ENDPOINT"))
                except Exception:
                    pass
        if data:
            live_count = len(live_summary)
            out.append(
                (
                    Finding(
                        finding_id=f"verify-http-{item.finding_id}",
                        title=f"HTTP Verify: {live_count}/{len(data)} target(s) live for {item.title or item.finding_id}"[:160],
                        severity=item.severity or ("Medium" if live_count else "Info"),
                        status="Confirmed" if live_count else "Unreachable",
                        source="Active HTTP Verify",
                        live_targets=", ".join(live_summary[:20]),
                    ),
                    "VERIFIED_BY",
                )
            )
        return out


InputType = FindingToVerifyHttp.InputType
OutputType = FindingToVerifyHttp.OutputType
