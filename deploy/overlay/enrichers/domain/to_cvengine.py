"""Passive CVEngine reads for a Domain node: pull what CVEngine already discovered. No scan is started.

Three enrichers:
- domain_to_subdomains_cvengine: hosts CVEngine already found for the domain.
- domain_to_cves_cvengine: CVE matches CVEngine recorded against the domain's hosts.
- domain_to_findings_cvengine: the merged findings list (scanner, hygiene, CVE) for the domain.

Each looks the domain up as a CVEngine target first; if there is none, it logs that and returns nothing
(CVEngine only knows a domain Ronald added and scanned there).
"""

from typing import Any, Dict, List

from flowsint_core.core.logger import Logger
from flowsint_core.utils import is_valid_domain
from flowsint_enrichers import cvengine_base as cve
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.cve import Cve
from flowsint_types.domain import Domain
from flowsint_types.finding import Finding


async def _target(enricher, domain: str) -> Dict[str, Any]:
    t = await cve.find_project_and_target(domain)
    if not t:
        Logger.warn(enricher.sketch_id, {"message": f"[CVEngine] no target named {domain}; add and scan it in CVEngine first."})
    return t or {}


@flowsint_enricher
class DomainToSubdomainsCvengine(cve.CvenginePassiveEnricher):
    """[CVEngine] Subdomains CVEngine already discovered for this domain (read-only; the domain must exist as a CVEngine target)."""

    InputType = Domain
    OutputType = Domain
    RELATIONSHIP = "HAS_SUBDOMAIN"

    @classmethod
    def name(cls): return "domain_to_subdomains_cvengine"
    @classmethod
    def category(cls): return "Domain"
    @classmethod
    def key(cls): return "domain"

    async def fetch(self, item) -> List[Dict[str, Any]]:
        d = item.domain.strip().lower()
        t = await _target(self, d)
        if not t:
            return []
        data = await cve.cve_get(f"projects/{t['project']}/hosts", params={"target_id": t["id"], "page_size": 200})
        return data.get("results") or []

    def build(self, item, data) -> List[Any]:
        out, d = [], item.domain.lower()
        seen = set()
        for row in data:
            h = (row.get("host") or "").strip().lower()
            if h and h != d and h.endswith("." + d) and h not in seen and is_valid_domain(h):
                seen.add(h)
                out.append(Domain(domain=h, root=False))
        return out


@flowsint_enricher
class DomainToCvesCvengine(cve.CvenginePassiveEnricher):
    """[CVEngine] CVE matches CVEngine recorded for this domain's hosts (read-only)."""

    InputType = Domain
    OutputType = Cve
    RELATIONSHIP = "HAS_CVE"

    @classmethod
    def name(cls): return "domain_to_cves_cvengine"
    @classmethod
    def category(cls): return "Domain"
    @classmethod
    def key(cls): return "domain"

    async def fetch(self, item) -> List[Dict[str, Any]]:
        d = item.domain.strip().lower()
        t = await _target(self, d)
        if not t:
            return []
        rows, page = [], 1
        while page <= 10:
            data = await cve.cve_get(f"projects/{t['project']}/matches", params={"host": d, "verdict": "active", "page": page, "page_size": 200})
            batch = data.get("results") or []
            rows.extend(batch)
            if len(batch) < 200:
                break
            page += 1
        return rows

    def build(self, item, data) -> List[Any]:
        out, seen = [], set()
        for row in data:
            c = row.get("cve") or {}
            cid = (c.get("cve_id") or "").upper()
            if not cid.startswith("CVE-") or cid in seen:
                continue
            seen.add(cid)
            out.append(Cve(
                cve_id=cid, name=c.get("title"), cvss=c.get("cvss"), severity=c.get("tier"),
                product=row.get("product"), exploited_in_the_wild=bool(c.get("kev")),
                published=str(c.get("published") or "") or None, source="CVEngine",
            ))
        return out


@flowsint_enricher
class DomainToFindingsCvengine(cve.CvenginePassiveEnricher):
    """[CVEngine] The merged findings (scanner, hygiene, CVE) CVEngine holds for this domain (read-only)."""

    InputType = Domain
    OutputType = Finding
    RELATIONSHIP = "HAS_FINDING"

    @classmethod
    def name(cls): return "domain_to_findings_cvengine"
    @classmethod
    def category(cls): return "Domain"
    @classmethod
    def key(cls): return "domain"

    async def fetch(self, item) -> List[Dict[str, Any]]:
        d = item.domain.strip().lower()
        t = await _target(self, d)
        if not t:
            return []
        data = await cve.cve_get(f"projects/{t['project']}/findings", params={"host": d, "status": "actionable", "page_size": 200})
        return data.get("results") or []

    def build(self, item, data) -> List[Any]:
        out = []
        for row in data:
            fid = str(row.get("id") or "")
            out.append(Finding(
                finding_id=f"cvengine-{row.get('type','')}-{fid}",
                title=row.get("title"), severity=(row.get("severity") or "").title() or None,
                status=row.get("status"), cve=(row.get("cve") if row.get("kind") == "cve" else None),
                component=row.get("host"), source="CVEngine",
            ))
        return out
