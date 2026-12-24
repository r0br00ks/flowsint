"""Subdomain-takeover detection: a dangling CNAME to a takeover-prone service.

For a Domain, follow its CNAME chain through Cloudflare DoH and, for every hop that matches a
takeover-prone service fingerprint (see takeover_fingerprints.py), check whether that hop still
resolves. A matching service whose hostname no longer resolves (no A record) is a takeover
candidate and becomes a Finding keyed on the stable sha256 of ``host + target``, so a re-run maps
back to the same node.

Passive only: this enricher uses DNS over HTTPS and never sends an HTTP request to the target, so
it is safe to run without the ``authorized`` gate (it is not an ActiveEnricher).
"""

import hashlib
from typing import Any, Dict, List

from flowsint_enrichers import dns_doh, takeover_fingerprints
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain
from flowsint_types.finding import Finding


@flowsint_enricher
class DomainToTakeoverCandidates(FetchEnricher):
    """[DNS over HTTPS] Dangling-CNAME / subdomain-takeover candidates: a domain whose CNAME points at a takeover-prone service that no longer resolves. Passive DNS only; nothing is sent to the target."""

    InputType = Domain
    OutputType = Finding
    RELATIONSHIP = "HAS_FINDING"
    SOURCE = "DNS CNAME (takeover)"

    @classmethod
    def name(cls) -> str:
        return "domain_to_takeover_candidates"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    def label_of(self, item) -> str:
        return item.domain

    async def _cname_chain(self, host: str) -> List[str]:
        """Follow CNAMEs from ``host`` until the chain ends or loops, returning each hop's target."""
        chain: List[str] = []
        seen = set()
        cur = host.lower()
        while cur and cur not in seen:
            seen.add(cur)
            try:
                recs, _ = await dns_doh.query(cur, "CNAME")
            except Exception:
                break  # a resolver timeout/transport error ends the chain; nothing further to follow
            targets = [r["data"].strip().rstrip(".").lower() for r in recs if r["type"] == "CNAME"]
            if not targets:
                break
            cur = targets[0]  # a CNAME is single-valued in practice
            chain.append(cur)
        return chain

    async def fetch(self, item) -> Dict[str, List[Dict[str, str]]]:
        host = item.domain.lower()
        findings: List[Dict[str, str]] = []
        for target in await self._cname_chain(host):
            service = takeover_fingerprints.match(target)
            if not service:
                continue
            try:
                status, _a_records = await dns_doh.query_status(target, "A")
            except Exception:
                continue  # a resolver timeout/transport error is not a takeover signal
            if status != 3:  # only NXDOMAIN marks the service as gone; NOERROR/SERVFAIL/NODATA do not
                continue
            findings.append({"host": host, "target": target, "service": service})
        return {"findings": findings}

    def build(self, item, data: Dict[str, Any]) -> List[Finding]:
        out: List[Finding] = []
        for f in data.get("findings") or []:
            host, target, service = f["host"], f["target"], f["service"]
            finding_id = "takeover-" + hashlib.sha256(f"{host}|{target}".encode()).hexdigest()[:16]
            out.append(
                Finding(
                    finding_id=finding_id,
                    title=f"Possible subdomain takeover: {host} -> {target} ({service})",
                    severity="High",
                    component=host,
                    source="DNS CNAME (Cloudflare DoH)",
                    cname_target=target,
                    service=service,
                )
            )
        return out


InputType = DomainToTakeoverCandidates.InputType
OutputType = DomainToTakeoverCandidates.OutputType
