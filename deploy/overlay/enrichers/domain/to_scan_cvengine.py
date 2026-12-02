"""Active: ask CVEngine to scan a domain. On demand only, gated by `authorized=yes`.

Adds the domain as a CVEngine target if it is not one, then starts a scan in the chosen mode (default
passive, public sources only) and returns a Scan-status Finding node. It does not wait for results; read
them later with the passive CVEngine enrichers. Uses a write-capable token (CVENGINE_WRITE_TOKEN), kept
separate from the read-only token the passive enrichers use.
"""

from typing import Any, Dict, List

import httpx

from flowsint_enrichers import cvengine_base as cve
from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import ActiveEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain
from flowsint_types.finding import Finding


async def _cve_post(path: str, body: Dict[str, Any], timeout: float = 60.0) -> Any:
    token = oh.env("CVENGINE_WRITE_TOKEN")
    if not token:
        raise oh.SourceError("CVENGINE_WRITE_TOKEN is not set on this container")
    url = f"{cve.cvengine_url()}/api/v1/{path.lstrip('/')}"
    headers = {"Authorization": f"Bearer {token}", "User-Agent": oh.USER_AGENT, "Content-Type": "application/json", "Accept": "application/json"}
    async with httpx.AsyncClient(timeout=timeout, verify=False, follow_redirects=True) as c:
        r = await c.post(url, json=body, headers=headers)
    if r.status_code not in (200, 201, 202):
        raise oh.SourceError(f"CVEngine POST {path} -> HTTP {r.status_code}: {r.text[:160]}")
    try:
        return r.json()
    except ValueError:
        return {}


@flowsint_enricher
class DomainToScanCvengine(ActiveEnricher):
    """[CVEngine] Add the domain to CVEngine and start a scan (ACTIVE: passive mode is public-source only; deep/standard send traffic). On demand, authorised only."""

    InputType = Domain
    OutputType = Finding
    RELATIONSHIP = "SCANNED_BY"
    SOURCE = "CVEngine scan"

    @classmethod
    def name(cls): return "domain_to_scan_cvengine"
    @classmethod
    def category(cls): return "Domain"
    @classmethod
    def key(cls): return "domain"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return [
            cls.authorized_param(),
            {"name": "mode", "type": "select", "description": "Scan depth. Passive uses public sources only and sends nothing to the target.",
             "required": False, "default": "passive",
             "options": [{"label": "Passive (public sources only)", "value": "passive"},
                         {"label": "Standard", "value": "standard"},
                         {"label": "Deep", "value": "deep"}]},
        ]

    def label_of(self, item) -> str:
        return item.domain

    async def fetch(self, item) -> Dict[str, Any]:
        self.require_authorized()
        d = item.domain.strip().lower()
        mode = str(self.params.get("mode") or "passive")
        t = await cve.find_project_and_target(d)
        if t:
            project, target_id = t["project"], t["id"]
        else:
            # Find a project to add it to (first one the token can write).
            projects = (await cve.cve_get("projects")).get("results") or []
            if not projects:
                raise oh.SourceError("no CVEngine project available to add the target to")
            project = projects[0]["slug"]
            created = await _cve_post(f"projects/{project}/targets", {"value": d, "mode": mode})
            rows = created.get("created") or []
            target_id = rows[0]["id"] if rows else None
            if target_id is None:
                raise oh.SourceError(f"CVEngine did not create a target for {d}: {str(created)[:120]}")
        started = await _cve_post(f"projects/{project}/targets/{target_id}/discover", {"mode": mode})
        return {"project": project, "target_id": target_id, "mode": mode, "scan_id": started.get("scan_id"), "status": started.get("status")}

    def build(self, item, data) -> List[Any]:
        if not data:
            return []
        return [Finding(
            finding_id=f"cvengine-scan-{data.get('scan_id')}",
            title=f"CVEngine {data.get('mode')} scan {data.get('status','started')} (scan {data.get('scan_id')})",
            status="Running", source="CVEngine", component=item.domain,
            url=f"{cve.cvengine_url()}/cve/projects/{data.get('project')}/",
        )]
