"""Website -> Active Nuclei Vulnerability Scan via Kali Arsenal bridge (requires authorized=yes)."""

from typing import Any, Dict, List

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.kali_client import run_kali_tool
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.finding import Finding
from flowsint_types.website import Website


@flowsint_enricher
class WebsiteToKaliNuclei(FetchEnricher):
    """[Kali Arsenal / Nuclei — ACTIVE] Runs Nuclei vulnerability templates against a Website URL via the Kali Arsenal container. Requires explicit authorized=yes."""

    InputType = Website
    OutputType = Finding
    RELATIONSHIP = "HAS_VULNERABILITY"
    SOURCE = "Kali Nuclei"

    @classmethod
    def name(cls) -> str:
        return "website_to_kali_nuclei"

    @classmethod
    def category(cls) -> str:
        return "Website"

    @classmethod
    def key(cls) -> str:
        return "url"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return [
            {
                "name": "authorized",
                "type": "select",
                "description": "Confirm you have explicit written authorization to actively scan this target.",
                "options": ["no", "yes"],
                "default": "no",
                "required": True,
            }
        ]

    def label_of(self, item: Website) -> str:
        return str(item.url)

    async def fetch(self, item: Website) -> Dict[str, Any]:
        auth = str((self.params or {}).get("authorized") or "no").strip().lower()
        if auth != "yes":
            raise oh.SourceError("Active scan refused: set authorized=yes to run Nuclei.")
        res = await run_kali_tool("nuclei", str(item.url), authorized=True, timeout=95.0)
        findings = res.get("parsed") or []
        return {"url": str(item.url), "findings": findings if isinstance(findings, list) else []}

    def build(self, item: Website, data: Dict[str, Any]) -> List[Any]:
        url = data.get("url") or str(item.url)
        findings = data.get("findings") or []
        out: List[Any] = []
        for idx, row in enumerate(findings[:25]):
            if not isinstance(row, dict):
                continue
            tid = str(row.get("template-id") or f"nuclei-{idx}")
            info = row.get("info") if isinstance(row.get("info"), dict) else {}
            name = str(info.get("name") or tid)
            sev = str(info.get("severity") or "Medium").capitalize()
            matched = str(row.get("matched-at") or url)
            try:
                out.append(
                    (
                        Finding(
                            finding_id=f"nuclei-{tid}-{abs(hash(matched)) % 100_000}",
                            title=f"[Nuclei] {name}"[:160],
                            severity=sev if sev in ("Critical", "High", "Medium", "Low", "Info") else "Medium",
                            status="Open",
                            source="Kali Nuclei",
                            url=matched,
                        ),
                        "HAS_VULNERABILITY",
                    )
                )
            except Exception:
                pass
        if not out:
            out.append(
                (
                    Finding(
                        finding_id=f"nuclei-clean-{abs(hash(url)) % 10_000_000}",
                        title=f"Kali Nuclei ({url}): 0 low+ findings detected"[:160],
                        severity="Info",
                        status="Info",
                        source="Kali Nuclei",
                    ),
                    "HAS_SUMMARY",
                )
            )
        return out


InputType = WebsiteToKaliNuclei.InputType
OutputType = WebsiteToKaliNuclei.OutputType
