"""Client helper for Flowsint enrichers calling the guardrailed Kali Arsenal HTTP bridge."""

from typing import Any, Dict

import httpx

from flowsint_enrichers import osint_http as oh

DEFAULT_KALI_URL = "http://100.93.251.35:8499"


async def run_kali_tool(
    tool: str,
    target: str,
    *,
    authorized: bool = False,
    timeout: float = 95.0,
) -> Dict[str, Any]:
    """Execute an allowlisted tool on the Kali Arsenal bridge over Tailscale."""
    base_url = (oh.env("KALI_ARSENAL_URL") or DEFAULT_KALI_URL).rstrip("/")
    token = oh.env("KALI_ARSENAL_TOKEN")
    if not token:
        raise oh.SourceError("KALI_ARSENAL_TOKEN is not set on this container.")

    async with httpx.AsyncClient(timeout=timeout) as client:
        r = await client.post(
            f"{base_url}/run",
            headers={"Authorization": f"Bearer {token}"},
            json={"tool": tool, "target": target, "authorized": authorized},
        )
    if r.status_code != 200:
        try:
            detail = r.json().get("error") or r.text[:200]
        except Exception:
            detail = r.text[:200]
        raise oh.SourceError(f"Kali Arsenal {tool} failed (HTTP {r.status_code}): {detail}")
    return r.json()
