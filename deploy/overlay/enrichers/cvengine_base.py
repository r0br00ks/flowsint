"""Client and base for the CVEngine bridge enrichers.

CVEngine (reNgine fork) runs on the Dockerfarm at https://100.93.251.35:2925 with a self-signed cert.
The only API is a custom JSON router under /api/v1/. Auth is `Authorization: Bearer cve_...`.

These enrichers are passive: they read what CVEngine already discovered. They never add a target or start a
scan. A read-only token (FLOWSINT_CVENGINE_TOKEN) cannot start one even if asked, so the credential is the
backstop for the behaviour. Starting a CVEngine scan is a separate active enricher, added only when Ronald
approves firing one, with its own non-read-only token.
"""

from typing import Any, Dict, List, Optional

import httpx

from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher  # noqa: F401  (re-exported for the enricher modules)
from flowsint_enrichers import osint_http as oh


def cvengine_url() -> str:
    return oh.env("CVENGINE_URL", "https://100.93.251.35:2925").rstrip("/")


def _token() -> str:
    t = oh.env("CVENGINE_TOKEN")
    if not t:
        raise oh.SourceError("CVENGINE_TOKEN is not set on this container")
    return t


async def cve_get(path: str, params: Optional[Dict[str, Any]] = None, timeout: float = 40.0) -> Any:
    """GET /api/v1/<path>. Self-signed cert, so verify is off against the fixed tailnet address only."""
    url = f"{cvengine_url()}/api/v1/{path.lstrip('/')}"
    headers = {"Authorization": f"Bearer {_token()}", "User-Agent": oh.USER_AGENT, "Accept": "application/json"}
    last = "no response"
    for attempt in range(3):
        try:
            async with httpx.AsyncClient(timeout=timeout, verify=False, follow_redirects=True) as c:
                r = await c.get(url, params=params, headers=headers)
            if r.status_code == 200:
                try:
                    return r.json()
                except ValueError:
                    raise oh.SourceError(f"CVEngine {path} did not return JSON")
            last = f"HTTP {r.status_code}: {r.text[:120]}"
            if r.status_code not in (429, 500, 502, 503, 504):
                break
        except (httpx.TimeoutException, httpx.TransportError) as e:
            last = f"{type(e).__name__}: {str(e)[:100]}"
        if attempt < 2:
            import asyncio

            await asyncio.sleep(2 * (attempt + 1))
    raise oh.SourceError(f"CVEngine {path} failed ({last})")


async def find_project_and_target(domain: str) -> Optional[Dict[str, Any]]:
    """Look across every project for a target whose name equals the domain. Returns the target row or None.

    The search endpoint is a substring match, so filter for an exact name on our side to avoid notexample.com.
    Input is validated by CVEngine's guard, so only pass a clean hostname.
    """
    data = await cve_get("projects/_all/targets", params={"q": domain, "page_size": 200})
    for row in (data.get("results") or []):
        if (row.get("name") or "").lower() == domain.lower():
            return row
    return None


class CvenginePassiveEnricher(FetchEnricher):
    """Base for the read-only CVEngine enrichers. fetch() looks up the domain's target first."""

    SOURCE = "CVEngine"

    def label_of(self, item: Any) -> str:
        return getattr(item, "domain", None) or str(item)
