"""The shared HTTP helper: form POSTs, the retry policy, redirects and the per-source rate limiter (E2),
plus the general get/get_json/env behaviour (E4).

The real get/post are captured at import time (E2) because the E2 tests stub the client and exercise the real
helpers; the E4 tests patch ``oh.httpx.AsyncClient`` and call ``oh.get``/``oh.get_json`` directly. Both suites are
kept here and they do not share fixtures, so neither interferes with the other.
"""

import asyncio
import json
from typing import Any, Dict, List

import httpx
import pytest

from flowsint_enrichers import osint_http as oh

# ---------------------------------------------------------------------------
# E2: captured-at-import helpers (form POSTs, retry policy, rate limiter, redirects)
# ---------------------------------------------------------------------------
REAL_GET = oh.get
REAL_POST = oh.post
REAL_GET_JSON = oh.get_json
REAL_POST_JSON = oh.post_json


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


# ---------------------------------------------------------------------------
# E4: general get/get_json/env behaviour
# ---------------------------------------------------------------------------
class FakeResponse:
    def __init__(self, status=200, text="ok", json_data=None, json_error=False):
        self.status_code = status
        self.text = text
        self._json_data = json_data
        self._json_error = json_error

    def json(self):
        if self._json_error:
            raise ValueError("not json")
        return self._json_data


class FakeClient:
    def __init__(self, script, calls, kwargs, state):
        self._script = script
        self._calls = calls
        self._kwargs = kwargs
        self._state = state

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return False

    async def request(self, method, url, params=None, data=None, headers=None):
        self._calls.append({"url": url, "params": params, "headers": dict(headers or {})})
        # A retry opens a new client; the shared state repeats the last response.
        item = self._script.pop(0) if self._script else self._state["last"]
        self._state["last"] = item
        if isinstance(item, Exception):
            raise item
        return item


def install(monkeypatch, *script):
    calls = []
    responses = list(script)
    state = {"last": None}

    def factory(*args, **kwargs):
        # One shared script: a retry gets the next response, not a fresh copy.
        return FakeClient(responses, calls, kwargs, state)

    monkeypatch.setattr(oh.httpx, "AsyncClient", factory)
    return calls


@pytest.fixture
def sleeps(monkeypatch, no_network):
    """Record rate-limiter sleeps and restore the real HTTP helpers the autouse no_network fixture
    blocks, so these tests exercise the real get/get_json against a fake AsyncClient (no network)."""
    monkeypatch.setattr(oh, "get", REAL_GET)
    monkeypatch.setattr(oh, "post", REAL_POST)
    monkeypatch.setattr(oh, "get_json", REAL_GET_JSON)
    monkeypatch.setattr(oh, "post_json", REAL_POST_JSON)
    recorded = []

    async def fake_sleep(seconds):
        recorded.append(seconds)

    monkeypatch.setattr(oh.asyncio, "sleep", fake_sleep)
    return recorded


def test_get_returns_response_and_sends_browser_user_agent(monkeypatch, sleeps):
    calls = install(monkeypatch, FakeResponse(status=200, text="hello"))

    response = asyncio.run(oh.get("https://example.test/api", params={"q": "x"}))

    assert response.text == "hello"
    assert len(calls) == 1
    assert calls[0]["url"] == "https://example.test/api"
    assert calls[0]["params"] == {"q": "x"}
    assert calls[0]["headers"]["User-Agent"] == oh.USER_AGENT
    assert sleeps == []


def test_get_custom_headers_override_the_default_user_agent(monkeypatch, sleeps):
    calls = install(monkeypatch, FakeResponse())

    asyncio.run(oh.get("https://example.test/", headers={"User-Agent": "custom", "X-A": "1"}))

    assert calls[0]["headers"] == {"User-Agent": "custom", "X-A": "1"}


def test_get_retries_on_500_and_returns_the_second_response(monkeypatch, sleeps):
    calls = install(monkeypatch, FakeResponse(500, "boom"), FakeResponse(200, "fine"))

    response = asyncio.run(oh.get("https://example.test/", retries=2))

    assert response.text == "fine"
    assert len(calls) == 2
    assert sleeps == [2.0]


def test_get_retries_on_429_and_honours_backoff(monkeypatch, sleeps):
    calls = install(monkeypatch, FakeResponse(429, "slow down"), FakeResponse(200))

    response = asyncio.run(oh.get("https://example.test/", retries=2))

    assert response.status_code == 200
    assert len(calls) == 2
    assert sleeps == [2.0]


def test_get_does_not_retry_a_client_error(monkeypatch, sleeps):
    calls = install(monkeypatch, FakeResponse(404, "missing"))

    with pytest.raises(oh.SourceError, match=r"HTTP 404"):
        asyncio.run(oh.get("https://example.test/nope", retries=3))

    assert len(calls) == 1
    assert sleeps == []


def test_get_retries_transport_errors_then_succeeds(monkeypatch, sleeps):
    calls = install(monkeypatch, httpx.ConnectTimeout("timed out"), FakeResponse(200, "late"))

    response = asyncio.run(oh.get("https://example.test/", retries=1))

    assert response.text == "late"
    assert len(calls) == 2
    assert sleeps == [2.0]


def test_get_raises_source_error_after_retries_are_exhausted(monkeypatch, sleeps):
    calls = install(monkeypatch, FakeResponse(502, "bad gateway"))

    with pytest.raises(oh.SourceError) as excinfo:
        asyncio.run(oh.get("https://example.test/x?token=secret", retries=1))

    assert len(calls) == 2
    assert sleeps == [2.0]
    message = str(excinfo.value)
    assert "HTTP 502" in message
    # The query string is stripped from the error so a token is not logged.
    assert "token=secret" not in message


def test_get_accepts_a_custom_ok_status_set(monkeypatch, sleeps):
    install(monkeypatch, FakeResponse(404, "gone"))

    response = asyncio.run(oh.get("https://example.test/", ok=(200, 404)))

    assert response.status_code == 404


def test_get_json_parses_the_body(monkeypatch, sleeps):
    install(monkeypatch, FakeResponse(json_data={"answer": 42}))

    assert asyncio.run(oh.get_json("https://example.test/")) == {"answer": 42}


def test_get_json_raises_source_error_on_non_json(monkeypatch, sleeps):
    install(monkeypatch, FakeResponse(text="<html>no</html>", json_error=True))

    with pytest.raises(oh.SourceError, match="did not return JSON"):
        asyncio.run(oh.get_json("https://example.test/"))


def test_env_strips_whitespace_and_uses_default(monkeypatch):
    monkeypatch.setenv("OVERLAY_TEST_VALUE", "  a-value  ")

    assert oh.env("OVERLAY_TEST_VALUE") == "a-value"
    assert oh.env("OVERLAY_TEST_MISSING", "fallback") == "fallback"


def test_a_response_over_the_size_cap_is_refused(monkeypatch, sleeps):
    install(monkeypatch, FakeResponse(200, "x" * 20))

    with pytest.raises(oh.SourceError, match="too large"):
        asyncio.run(oh.get("https://example.test/big", max_bytes=5))

    assert sleeps == []


def test_a_response_under_the_size_cap_passes(monkeypatch, sleeps):
    install(monkeypatch, FakeResponse(200, "x" * 4))

    response = asyncio.run(oh.get("https://example.test/small", max_bytes=5))

    assert response.text == "xxxx"


def test_check_size_uses_content_then_text():
    class Under:
        content = b"y" * 4

    class OverContent:
        content = b"y" * 6

    class OverText:
        text = "z" * 6

    assert oh.check_size(Under(), "https://example.test/", max_bytes=5) is not None
    with pytest.raises(oh.SourceError, match="too large"):
        oh.check_size(OverContent(), "https://example.test/", max_bytes=5)
    with pytest.raises(oh.SourceError, match="too large"):
        oh.check_size(OverText(), "https://example.test/", max_bytes=5)
