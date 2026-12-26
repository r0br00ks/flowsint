"""Finding -> Exploit-DB Advisories via searchsploit (Kali Arsenal bridge)."""

import re
from typing import Any, Dict, List

from flowsint_enrichers.kali_client import run_kali_tool
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.finding import Finding

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def _query_for_finding(item: Finding) -> str:
    text = f"{item.cve or ''} {item.component or ''} {item.component_version or ''} {item.title or ''}"
    m = CVE_RE.search(text)
    if m:
        return m.group(0).upper()
    parts = [p.strip() for p in (item.component or "", item.component_version or "") if p and p.strip()]
    q = " ".join(parts) or (item.title or "")[:40]
    return re.sub(r"[^A-Za-z0-9 ._:/-]", " ", q).strip()[:60]


@flowsint_enricher
class FindingToKaliSearchsploit(FetchEnricher):
    """[Kali Arsenal / SearchSploit] Searches the offline Exploit-DB database in Kali Arsenal for known public exploits matching a Finding's CVE or software component."""

    InputType = Finding
    OutputType = Finding
    RELATIONSHIP = "HAS_EXPLOIT"
    SOURCE = "Kali SearchSploit"

    @classmethod
    def name(cls) -> str:
        return "finding_to_kali_searchsploit"

    @classmethod
    def category(cls) -> str:
        return "Finding"

    @classmethod
    def key(cls) -> str:
        return "finding_id"

    def label_of(self, item: Finding) -> str:
        return item.title or item.finding_id

    async def fetch(self, item: Finding) -> Dict[str, Any]:
        query = _query_for_finding(item)
        if len(query) < 2:
            return {"query": query, "exploits": []}
        res = await run_kali_tool("searchsploit", query, timeout=35.0)
        exploits = res.get("parsed") or []
        return {"query": query, "exploits": exploits if isinstance(exploits, list) else []}

    def build(self, item: Finding, data: Dict[str, Any]) -> List[Any]:
        query = data.get("query") or ""
        exploits = data.get("exploits") or []
        out: List[Any] = []
        for row in exploits[:10]:
            if not isinstance(row, dict):
                continue
            edb = str(row.get("EDB-ID") or "").strip()
            title = str(row.get("Title") or "").strip()
            if not edb or not title:
                continue
            try:
                out.append(
                    (
                        Finding(
                            finding_id=f"edb-{edb}",
                            title=f"EDB-{edb}: {title}"[:160],
                            severity="High",
                            status="Open",
                            source="Kali SearchSploit",
                            url=f"https://www.exploit-db.com/exploits/{edb}",
                        ),
                        "HAS_EXPLOIT",
                    )
                )
            except Exception:
                pass
        if not out:
            out.append(
                (
                    Finding(
                        finding_id=f"edb-none-{abs(hash(query.lower())) % 10_000_000}",
                        title=f"SearchSploit ({query}): no public Exploit-DB entries found"[:160],
                        severity="Info",
                        status="Info",
                        source="Kali SearchSploit",
                    ),
                    "HAS_SUMMARY",
                )
            )
        return out


InputType = FindingToKaliSearchsploit.InputType
OutputType = FindingToKaliSearchsploit.OutputType
