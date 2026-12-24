"""Small HTTP helper shared by the free-source enrichers: browser-style User-Agent, retries with backoff."""

import asyncio
import os
import time
from typing import Any, Dict, Iterable, Optional

import httpx

USER_AGENT = "Mozilla/5.0 (compatible; flowsint-enricher/1.0)"
# Statuses worth asking again: the source is busy, not the request wrong.
RETRY_STATUS = (429, 500, 502, 503, 504, 522, 524)
# A response body over this size is refused: a public API or HTML page this large is a mis-parse or
# a broken source, and parsing it further only wastes memory. Overridable per call via ``max_bytes``.
MAX_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MB


class SourceError(Exception):
    """A data source was unreachable, refused the call or returned something unexpected."""


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def check_size(r: httpx.Response, url: str, max_bytes: int = MAX_RESPONSE_BYTES) -> httpx.Response:
    """Refuse a response whose body exceeds ``max_bytes``; returns ``r`` unchanged otherwise.

    httpx exposes the raw body as ``.content``; the test stubs expose only ``.text``, so both are
    tried so the cap holds for the real client and stays transparent to the harness.
    """
    body = getattr(r, "content", None)
    if body is None:
        body = getattr(r, "text", None)
    if body is not None and len(body) > max_bytes:
        raise SourceError(f"{url.split('?')[0]} response too large ({len(body)} bytes > {max_bytes})")
    return r


class RateLimiter:
    """Spaces the calls to one source so a public API is never asked for more than one request per interval.

    One instance per source, shared by every enricher that talks to it, so the limit holds for the whole worker
    process and not just for one run. The lock is kept per event loop because celery runs each task in a new one.
    """

    def __init__(self, interval: float) -> None:
        self.interval = interval
        self._locks: Dict[int, asyncio.Lock] = {}
        self._next_free = 0.0

    async def wait(self) -> None:
        """Blocks until this caller may send its request."""
        if self.interval <= 0:
            return
        loop = asyncio.get_running_loop()
        lock = self._locks.get(id(loop))
        if lock is None:
            lock = self._locks[id(loop)] = asyncio.Lock()
        async with lock:
            now = time.monotonic()
            if self._next_free > now:
                await asyncio.sleep(self._next_free - now)
            self._next_free = max(self._next_free, now) + self.interval


async def _request(
    method: str,
    url: str,
    params: Optional[Dict[str, Any]] = None,
    data: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 30.0,
    retries: int = 2,
    ok: Iterable[int] = (200,),
    follow_redirects: bool = True,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> httpx.Response:
    """One request with retries on timeouts, 429 and 5xx. Returns the response if its status is in `ok`.

    `follow_redirects` defaults to True to keep the RDAP and CDX enrichers working (they rely on
    301/302 to their authoritative server). Sources that put a secret in a custom header must pass
    False: httpx only strips `Authorization` on a cross-origin redirect, so an `Auth-Key` or
    `api-key` would otherwise be forwarded to wherever a redirect points.

    A response body larger than ``max_bytes`` is refused (see :func:`check_size`).
    """
    hdrs = {"User-Agent": USER_AGENT}
    hdrs.update(headers or {})
    last = "no response"
    for attempt in range(retries + 1):
        try:
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=follow_redirects) as c:
                r = await c.request(method, url, params=params, data=data, headers=hdrs)
            if r.status_code in tuple(ok):
                return check_size(r, url, max_bytes)
            last = f"HTTP {r.status_code}: {r.text[:120]}"
            if r.status_code not in RETRY_STATUS:
                break
        except (httpx.TimeoutException, httpx.TransportError) as e:
            last = f"{type(e).__name__}: {str(e)[:100]}"
        if attempt < retries:
            await asyncio.sleep(2 * (attempt + 1))
    raise SourceError(f"{url.split('?')[0]} failed ({last})")


async def get(
    url: str,
    params: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 30.0,
    retries: int = 2,
    ok: Iterable[int] = (200,),
    follow_redirects: bool = True,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> httpx.Response:
    """GET with retries on timeouts, 429 and 5xx. Returns the response if its status is in `ok`."""
    return await _request("GET", url, params=params, headers=headers, timeout=timeout, retries=retries, ok=ok, follow_redirects=follow_redirects, max_bytes=max_bytes)


async def post(
    url: str,
    data: Optional[Dict[str, Any]] = None,
    params: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 30.0,
    retries: int = 2,
    ok: Iterable[int] = (200,),
    follow_redirects: bool = True,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> httpx.Response:
    """POST a form-encoded body with the same retry policy as get(). Used by the sources that refuse GET."""
    return await _request("POST", url, params=params, data=data, headers=headers, timeout=timeout, retries=retries, ok=ok, follow_redirects=follow_redirects, max_bytes=max_bytes)


def _json(r: httpx.Response, url: str) -> Any:
    try:
        return r.json()
    except ValueError:
        raise SourceError(f"{url.split('?')[0]} did not return JSON: {r.text[:100]!r}")


async def get_json(url: str, **kw: Any) -> Any:
    return _json(await get(url, **kw), url)


async def post_json(url: str, **kw: Any) -> Any:
    return _json(await post(url, **kw), url)
