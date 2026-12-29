"""Technology -> End-of-Life status via endoflife.date free API."""

import re
from datetime import date
from typing import Any, Dict, List, Optional

import httpx

from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.finding import Finding
from flowsint_types.technology import Technology

PRODUCT_ALIASES = {
    "apache httpd": "apache",
    "apache": "apache",
    "httpd": "apache",
    "nginx": "nginx",
    "openssh": "openssh",
    "openssl": "openssl",
    "node.js": "nodejs",
    "nodejs": "nodejs",
    "node": "nodejs",
    "python": "python",
    "php": "php",
    "postgresql": "postgresql",
    "postgres": "postgresql",
    "mysql": "mysql",
    "mariadb": "mariadb",
    "redis": "redis",
    "wordpress": "wordpress",
    "django": "django",
    "next.js": "nextjs",
    "nextjs": "nextjs",
    "ubuntu": "ubuntu",
    "debian": "debian",
    "alpine": "alpine-linux",
    "kubernetes": "kubernetes",
    "docker": "docker-engine",
    "traefik": "traefik",
    "jquery": "jquery",
}


def _slug_for_product(name: Optional[str]) -> str:
    raw = (name or "").strip().lower()
    if raw in PRODUCT_ALIASES:
        return PRODUCT_ALIASES[raw]
    for k, v in PRODUCT_ALIASES.items():
        if k in raw:
            return v
    return re.sub(r"[^a-z0-9-]+", "-", raw).strip("-")


def _match_cycle(cycles: List[Dict[str, Any]], version: Optional[str]) -> Optional[Dict[str, Any]]:
    if not version or not cycles:
        return None
    ver = version.strip().lstrip("v")
    # Try exact cycle match, then major.minor, then major
    parts = ver.split(".")
    candidates = [ver]
    if len(parts) >= 2:
        candidates.append(f"{parts[0]}.{parts[1]}")
    if parts:
        candidates.append(parts[0])
    for cand in candidates:
        for row in cycles:
            if isinstance(row, dict) and str(row.get("cycle") or "").strip().lower() == cand.lower():
                return row
    return None


def _is_eol(eol_value: Any) -> bool:
    if eol_value is True:
        return True
    if isinstance(eol_value, str):
        try:
            return date.fromisoformat(eol_value[:10]) <= date.today()
        except ValueError:
            return False
    return False


@flowsint_enricher
class TechnologyToEol(FetchEnricher):
    """[endoflife.date] Free passive End-of-Life (EOL) and support status lookup for a technology and version."""

    InputType = Technology
    OutputType = Finding
    RELATIONSHIP = "HAS_EOL_STATUS"
    SOURCE = "endoflife.date"

    @classmethod
    def name(cls) -> str:
        return "technology_to_eol"

    @classmethod
    def category(cls) -> str:
        return "Technology"

    @classmethod
    def key(cls) -> str:
        return "name"

    def label_of(self, item: Technology) -> str:
        return f"{item.name} {item.version}".strip() if item.version else (item.name or "")

    async def fetch(self, item: Technology) -> Dict[str, Any]:
        slug = _slug_for_product(item.name)
        if not slug:
            return {"slug": "", "cycle": None, "latest": None}
        url = f"https://endoflife.date/api/{slug}.json"
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(url, headers={"Accept": "application/json"})
            if resp.status_code == 404:
                return {"slug": slug, "cycle": None, "latest": None}
            resp.raise_for_status()
            cycles = resp.json()
        if not isinstance(cycles, list) or not cycles:
            return {"slug": slug, "cycle": None, "latest": None}
        matched = _match_cycle(cycles, item.version)
        latest = cycles[0].get("latest") if isinstance(cycles[0], dict) else None
        return {"slug": slug, "cycle": matched, "latest": latest, "url": f"https://endoflife.date/{slug}"}

    def build(self, item: Technology, data: Dict[str, Any]) -> List[Any]:
        slug = data.get("slug") or ""
        cycle = data.get("cycle")
        if not isinstance(cycle, dict):
            return []
        cycle_id = str(cycle.get("cycle") or "").strip()
        eol_val = cycle.get("eol")
        eol_hit = _is_eol(eol_val)
        latest = cycle.get("latest") or data.get("latest") or ""
        severity = "Medium" if eol_hit else "Info"
        status = "Open" if eol_hit else "Info"
        state_text = (
            f"EOL ({eol_val})" if isinstance(eol_val, str) and eol_hit else ("End-of-Life" if eol_hit else "Supported")
        )
        title = f"{item.name} {item.version or cycle_id}: {state_text}"
        if latest:
            title += f" (latest: {latest})"
        return [
            (
                Finding(
                    finding_id=f"eol-{slug}-{cycle_id}",
                    title=title[:160],
                    severity=severity,
                    status=status,
                    component=item.name,
                    component_version=item.version or cycle_id,
                    source="endoflife.date",
                    url=data.get("url") or f"https://endoflife.date/{slug}",
                ),
                "HAS_EOL_STATUS",
            )
        ]


InputType = TechnologyToEol.InputType
OutputType = TechnologyToEol.OutputType
