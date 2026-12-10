"""The shared HTTP helper: form POSTs, the retry policy and the per-source rate limiter.

The real get/post are captured at import time because the conftest replaces the module attributes during the
test run to catch anything that would reach the network.
"""

import asyncio
import json
from typing import Any, Dict, List

import pytest

from flowsint_enrichers import osint_http as oh

REAL_GET = oh.get
REAL_POST = oh.post
REAL_GET_JSON = oh.get_json


class _Response:
    def __init__(self, status_code: int, payload: Any = None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text if payload is None else json.dumps(payload)

    def json(self) -> Any:
        if self._payload is None:
            raise ValueError("not json")
        return self._payload


class _Client:
    def __init__(self, responses: List[_Response], calls: List[Dict[str, Any]]) -> None:
        self._responses = responses  # shared: a retry must get the next answer, not the first one again
        self._calls = calls

    async def __aenter__(self) -> "_Client":
        return self

    async def __aexit__(self, *exc: Any) -> bool:
        return False

    async def request(self, method: str, url: str, params: Any = None, data: Any = None, headers: Any = None) -> _Response:
        self._calls.append({"method": method, "url": url, "params": params, "data": data, "headers": headers})
        return self._responses.pop(0) if self._responses else _Response(500, text="no response left")


def _install(monkeypatch: pytest.MonkeyPatch, responses: List[_Response]) -> List[Dict[str, Any]]:
    calls: List[Dict[str, Any]] = []
    monkeypatch.setattr(oh.httpx, "AsyncClient", lambda **kwargs: _Client(responses, calls))
    return calls


def test_post_sends_a_form_body_with_the_given_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _install(monkeypatch, [_Response(200, {"query_status": "ok"})])

    data = asyncio.run(REAL_POST("https://urlhaus-api.abuse.ch/v1/host/", data={"host": "example.com"}, headers={"Auth-Key": "dummy-key"})).json()

    assert data == {"query_status": "ok"}
    assert calls[0]["method"] == "POST"
    assert calls[0]["data"] == {"host": "example.com"}
    assert calls[0]["headers"]["Auth-Key"] == "dummy-key"
    assert calls[0]["headers"]["User-Agent"] == oh.USER_AGENT


def test_a_429_is_retried_and_the_next_answer_is_returned(monkeypatch: pytest.MonkeyPatch, no_network: List[float]) -> None:
    calls = _install(monkeypatch, [_Response(429, text="slow down"), _Response(200, {"ok": True})])

    response = asyncio.run(REAL_GET("https://example.test/api"))

    assert response.json() == {"ok": True}
    assert len(calls) == 2
    assert no_network == [2]  # one backoff sleep between the two attempts


def test_a_client_error_is_not_retried(monkeypatch: pytest.MonkeyPatch, no_network: List[float]) -> None:
    calls = _install(monkeypatch, [_Response(403, text="forbidden")])

    with pytest.raises(oh.SourceError) as err:
        asyncio.run(REAL_GET("https://example.test/api"))

    assert "HTTP 403" in str(err.value)
    assert len(calls) == 1
    assert no_network == []


def test_an_answer_that_is_not_json_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, [_Response(200, text="<html>hello</html>")])
    # get_json calls the module-level get, which the conftest replaced: put the real one back for this test.
    monkeypatch.setattr(oh, "get", REAL_GET)

    with pytest.raises(oh.SourceError) as err:
        asyncio.run(REAL_GET_JSON("https://example.test/api"))

    assert "did not return JSON" in str(err.value)


def test_the_rate_limiter_spaces_calls_to_one_source(no_network: List[float]) -> None:
    limiter = oh.RateLimiter(2.5)

    async def _two_calls() -> None:
        await limiter.wait()
        await limiter.wait()

    asyncio.run(_two_calls())

    assert len(no_network) == 1
    assert no_network[0] > 2.0  # the second call had to wait out the interval


def test_a_limiter_without_an_interval_never_sleeps(no_network: List[float]) -> None:
    limiter = oh.RateLimiter(0)

    async def _two_calls() -> None:
        await limiter.wait()
        await limiter.wait()

    asyncio.run(_two_calls())

    assert no_network == []


def test_redirects_are_followed_by_default_but_can_be_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: List[Dict[str, Any]] = []

    def _client(**kwargs: Any) -> _Client:
        captured.append(kwargs)
        return _Client([_Response(200, {"ok": True})], [])

    monkeypatch.setattr(oh.httpx, "AsyncClient", _client)

    asyncio.run(REAL_GET("https://example.test/api"))
    asyncio.run(REAL_GET("https://example.test/api", follow_redirects=False))

    assert captured[0]["follow_redirects"] is True
    assert captured[1]["follow_redirects"] is False
