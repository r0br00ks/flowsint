"""Unit tests for the shared HTTP helper (deploy/overlay/enrichers/osint_http.py)."""

import asyncio

import httpx
import pytest

from flowsint_enrichers import osint_http as oh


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

    async def get(self, url, params=None, headers=None):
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
def sleeps(monkeypatch):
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
