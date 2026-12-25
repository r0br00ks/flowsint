"""Enrich a Finding with CVE context: spawns linked CVE nodes plus FIRST EPSS and CISA KEV status."""

import re
from typing import Any, Dict, List

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.cve.to_epss_kev import _kev_index
from flowsint_enrichers.domain.to_entities_in_properties import _texts
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.cve import Cve
from flowsint_types.finding import Finding

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


def _cves_in_finding(finding: Finding) -> List[str]:
    seen: set = set()
    out: List[str] = []
    texts: List[str] = []
    if finding.cve:
        texts.append(str(finding.cve))
    texts.extend(_texts(finding.model_dump()))
    for m in CVE_RE.findall("\n".join(texts)):
        cid = m.upper()
        if cid not in seen:
            seen.add(cid)
            out.append(cid)
    return out


@flowsint_enricher
class FindingToCveContext(FetchEnricher):
    """[Finding Pivot] Extracts any CVE IDs referenced by a Finding, creates linked CVE nodes, and enriches them with FIRST EPSS exploitation probability and CISA KEV status."""

    InputType = Finding
    OutputType = Cve
    RELATIONSHIP = "REFERENCES_CVE"
    SOURCE = "EPSS / CISA KEV"

    @classmethod
    def name(cls) -> str:
        return "finding_to_cve_context"

    @classmethod
    def category(cls) -> str:
        return "Finding"

    @classmethod
    def key(cls) -> str:
        return "finding_id"

    def label_of(self, item: Finding) -> str:
        return item.title or item.finding_id

    async def fetch(self, item: Finding) -> List[Dict[str, Any]]:
        cves = _cves_in_finding(item)
        if not cves:
            return []
        kev = await _kev_index()
        rows: List[Dict[str, Any]] = []
        for cid in cves[:15]:
            epss_row = None
            try:
                resp = await oh.get_json("https://api.first.org/data/v1/epss", params={"cve": cid})
                data = resp.get("data") or []
                epss_row = data[0] if data else None
            except Exception:
                epss_row = None
            rows.append({"cve_id": cid, "epss": epss_row, "kev": kev.get(cid)})
        return rows

    def build(self, item: Finding, data: List[Dict[str, Any]]) -> List[Any]:
        out: List[Any] = []
        for row in data:
            cid = row["cve_id"]
            e = row["epss"]
            k = row["kev"]
            sev = None
            if k:
                ransom = str(k.get("knownRansomwareCampaignUse", "")).lower() == "known"
                sev = "critical" if ransom else "high"
            elif e:
                score = float(e["epss"])
                sev = "high" if score >= 0.5 else "medium" if score >= 0.1 else "low"
            cve_node = Cve(
                cve_id=cid,
                name=(k.get("vulnerabilityName") if k else None),
                severity=sev,
                product=(k.get("product") if k else item.component),
                exploited_in_the_wild=bool(k),
                published=(k.get("dateAdded") if k else None),
                url=f"https://nvd.nist.gov/vuln/detail/{cid}",
                source="EPSS / CISA KEV",
            )
            out.append((cve_node, "REFERENCES_CVE"))
            if k:
                ransom = str(k.get("knownRansomwareCampaignUse", "")).lower() == "known"
                out.append(
                    (
                        Finding(
                            finding_id=f"kev-{cid}",
                            title=f"CISA KEV: {cid} exploited in the wild ({k.get('vendorProject')} {k.get('product')})"
                            + ("; ransomware" if ransom else ""),
                            severity="Critical" if ransom else "High",
                            status="Open",
                            cve=cid,
                            component=k.get("product"),
                            date=k.get("dateAdded"),
                            url=f"https://nvd.nist.gov/vuln/detail/{cid}",
                            source="CISA KEV",
                        ),
                        "HAS_CONTEXT",
                    )
                )
        return out


InputType = FindingToCveContext.InputType
OutputType = FindingToCveContext.OutputType
