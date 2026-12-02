"""Client for the ARTEX bridge: log in with the admin password (ARTEX has no service-token feature),
cache the JWT in Redis, and create a pentest task. Active; used only by an authorised enricher.

Credentials: FLOWSINT_ARTEX_URL, FLOWSINT_ARTEX_PASSWORD (the ARTEX admin password, from Bitwarden).
The username is the ARTEX built-in admin, "ARTEX".
"""

import time
from typing import Any, Dict, Optional

import httpx

from flowsint_enrichers import osint_http as oh

_JWT_KEY = "flowsint:artex:jwt"


def artex_url() -> str:
    return oh.env("ARTEX_URL", "http://100.93.251.35:2922").rstrip("/")


def _redis():
    import os

    import redis

    return redis.Redis.from_url(os.environ.get("REDIS_URL", "redis://redis:6379/0"), decode_responses=True)


async def _login() -> str:
    pw = oh.env("ARTEX_PASSWORD")
    if not pw:
        raise oh.SourceError("ARTEX_PASSWORD is not set on this container (put the ARTEX admin password in Bitwarden as ARTEX__ADMIN_PASSWORD)")
    async with httpx.AsyncClient(timeout=30.0) as c:
        r = await c.post(f"{artex_url()}/api/auth/login", json={"username": "ARTEX", "password": pw})
    if r.status_code != 200:
        raise oh.SourceError(f"ARTEX login failed: HTTP {r.status_code}")
    tok = r.json().get("token")
    if not tok:
        raise oh.SourceError("ARTEX login returned no token")
    try:
        _redis().setex(_JWT_KEY, 6 * 24 * 3600, tok)  # token lives 7 days; refresh at 6
    except Exception:
        pass
    return tok


async def _token(force: bool = False) -> str:
    if not force:
        try:
            cached = _redis().get(_JWT_KEY)
            if cached:
                return cached
        except Exception:
            pass
    return await _login()


async def create_task(goal: str, name: str, description: str, target_gate: bool = True) -> Dict[str, Any]:
    body = {"name": name, "description": description, "goal": goal, "target_gate": target_gate}
    for attempt in range(2):
        tok = await _token(force=(attempt == 1))
        async with httpx.AsyncClient(timeout=60.0) as c:
            r = await c.post(f"{artex_url()}/api/tasks", json=body, headers={"Authorization": f"Bearer {tok}"})
        if r.status_code == 401 and attempt == 0:
            continue  # token stale, re-login once
        if r.status_code not in (200, 201):
            raise oh.SourceError(f"ARTEX create task -> HTTP {r.status_code}: {r.text[:160]}")
        return r.json()
    raise oh.SourceError("ARTEX create task failed after re-login")


def task_link(task_id: str) -> str:
    return f"{artex_url()}/function/tasks/detail?id={task_id}"
