"""Active: run a RedWitness LLM-app test against a chatbot URL. On demand, authorised only.

RedWitness requires every run to be inside a scope a human admin has signed, and it refuses to scan a URL
that is not an endpoint in that scope. This enricher never signs a scope and never attests authorisation for
Ronald. It uses a CI token (FLOWSINT_REDWITNESS_CI_TOKEN) bound to a scope Ronald signed:
- if the URL is already in that scope, it starts the test and returns the run link;
- if it is not, it starts nothing and returns a Finding telling Ronald to add it in RedWitness first.

The chatbot's request template and response path cannot be inferred from a bare URL, so the endpoint must be
defined in RedWitness by a human anyway. This enricher only triggers runs for endpoints already set up.
"""

from typing import Any, Dict, List

import hashlib

import httpx

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import ActiveEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.finding import Finding
from flowsint_types.website import Website


def _rw_url() -> str:
    return oh.env("REDWITNESS_URL", "https://redwitness.brookshome.party").rstrip("/")


def _blocked_id(url: str) -> str:
    """Stable id for a blocked URL: the graph MERGEs on the finding_id, so it must be deterministic.

    Python's builtin hash() is salted per process (PYTHONHASHSEED), so two worker processes would build
    a different id for the same URL and create duplicate nodes. A sha256 digest of the normalised URL is
    the same in every process.
    """
    return f"redwitness-blocked-{hashlib.sha256(url.strip().encode('utf-8')).hexdigest()[:12]}"


@flowsint_enricher
class WebsiteToTestRedwitness(ActiveEnricher):
    """[RedWitness] Run an LLM red-team test against this chatbot URL (ACTIVE). Only runs if the URL is already in a scope you signed in RedWitness."""

    InputType = Website
    OutputType = Finding
    RELATIONSHIP = "TESTED_BY"
    SOURCE = "RedWitness"

    @classmethod
    def name(cls): return "website_to_test_redwitness"
    @classmethod
    def category(cls): return "Website"
    @classmethod
    def key(cls): return "url"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return [
            cls.authorized_param(),
            {"name": "scope_id", "type": "string", "description": "RedWitness scope id this URL belongs to (from a scope you signed).", "required": True, "default": ""},
        ]

    def label_of(self, item) -> str:
        return str(item.url)

    async def fetch(self, item) -> Dict[str, Any]:
        self.require_authorized()
        token = oh.env("REDWITNESS_CI_TOKEN")
        if not token:
            raise oh.SourceError("REDWITNESS_CI_TOKEN is not set (sign a scope in RedWitness, mint a CI token for its lineage, and store it in Bitwarden as REDWITNESS__CI_TOKEN)")
        scope_id = str(self.params.get("scope_id") or "").strip()
        if not scope_id:
            raise oh.SourceError("scope_id is required: the RedWitness scope this URL is authorised under")
        url = str(item.url)
        body = {"scope_id": scope_id, "endpoint_url": url}  # no library_id => OWASP starter kit
        async with httpx.AsyncClient(timeout=60.0, verify=True, follow_redirects=True) as c:
            r = await c.post(f"{_rw_url()}/api/scan-ci", json=body, headers={"Authorization": f"Bearer {token}", "User-Agent": oh.USER_AGENT})
        if r.status_code == 409:
            return {"url": url, "blocked": True, "detail": r.text[:160]}
        if r.status_code not in (200, 202):
            raise oh.SourceError(f"RedWitness scan-ci -> HTTP {r.status_code}: {r.text[:160]}")
        job = r.json()
        return {"url": url, "job_id": job.get("job_id"), "status": job.get("status"), "cases": job.get("cases")}

    def build(self, item, data) -> List[Any]:
        if not data:
            return []
        url = data["url"]
        if data.get("blocked"):
            return [Finding(finding_id=_blocked_id(url),
                            title=f"RedWitness refused {url}: not in the signed scope. Add it in RedWitness, then retry.",
                            status="Blocked", source="RedWitness", component=url, url=f"{_rw_url()}/new")]
        job_id = data.get("job_id")
        return [Finding(finding_id=f"redwitness-job-{job_id}",
                        title=f"RedWitness test {data.get('status','queued')} ({data.get('cases','?')} cases) for {url}",
                        status="Running", source="RedWitness", component=url, url=f"{_rw_url()}/runs/{job_id}")]
