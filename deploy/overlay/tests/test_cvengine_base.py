"""Unit tests for the CVEngine bridge (cvengine_base.py and the passive read enrichers).

The read-only token path is exercised explicitly: a write token in the environment must not be
used, and a passive enricher must never call the write helper that starts a scan.
"""

import asyncio
from unittest.mock import MagicMock

import httpx
import pytest

from flowsint_enrichers import cvengine_base as cve
from flowsint_enrichers.domain import to_cvengine
from flowsint_enrichers.domain import to_scan_cvengine
from flowsint_types.domain import Domain

READ_TOKEN = "cve_read_token_value"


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
        self._calls.append(
            {"method": "GET", "url": url, "params": params, "headers": dict(headers or {})}
        )
        item = self._script.pop(0) if self._script else self._state["last"]
        self._state["last"] = item
        if isinstance(item, Exception):
            raise item
        return item

    async def post(self, *args, **kwargs):  # pragma: no cover - must never be reached
        raise AssertionError("a passive CVEngine enricher must never POST")


def install(monkeypatch, *script):
    calls = []
    responses = list(script)
    state = {"last": None}

    def factory(*args, **kwargs):
        # One shared script so a retry consumes the next response.
        return FakeClient(responses, calls, kwargs, state)

    monkeypatch.setattr(cve.httpx, "AsyncClient", factory)
    return calls


@pytest.fixture
def no_sleep(monkeypatch):
    import asyncio as asyncio_module

    async def fake_sleep(_seconds):
        return None

    monkeypatch.setattr(asyncio_module, "sleep", fake_sleep)


@pytest.fixture
def configured(monkeypatch):
    monkeypatch.setenv("CVENGINE_URL", "https://cvengine.example:2925/")
    monkeypatch.setenv("CVENGINE_TOKEN", READ_TOKEN)


def test_cvengine_url_defaults_when_unset(monkeypatch):
    monkeypatch.delenv("CVENGINE_URL", raising=False)

    assert cve.cvengine_url() == "https://100.93.251.35:2925"


def test_cvengine_url_strips_a_trailing_slash(monkeypatch):
    monkeypatch.setenv("CVENGINE_URL", "https://cvengine.example:2925/")

    assert cve.cvengine_url() == "https://cvengine.example:2925"


def test_token_requires_the_read_only_variable(monkeypatch):
    monkeypatch.delenv("CVENGINE_TOKEN", raising=False)
    monkeypatch.setenv("CVENGINE_WRITE_TOKEN", "write-token-must-not-substitute")

    with pytest.raises(cve.oh.SourceError, match="CVENGINE_TOKEN is not set"):
        cve._token()


def test_cve_get_sends_the_read_only_bearer_token(monkeypatch, configured, no_sleep):
    calls = install(monkeypatch, FakeResponse(json_data={"results": []}))
    monkeypatch.setenv("CVENGINE_WRITE_TOKEN", "write-token-must-not-be-used")

    result = asyncio.run(cve.cve_get("/projects", params={"page_size": 1}))

    assert result == {"results": []}
    assert len(calls) == 1
    assert calls[0]["method"] == "GET"
    assert calls[0]["url"] == "https://cvengine.example:2925/api/v1/projects"
    assert calls[0]["params"] == {"page_size": 1}
    assert calls[0]["headers"]["Authorization"] == f"Bearer {READ_TOKEN}"
    assert calls[0]["headers"]["Accept"] == "application/json"
    assert calls[0]["headers"]["User-Agent"] == cve.oh.USER_AGENT


def test_cve_get_retries_a_429_then_returns_json(monkeypatch, configured, no_sleep):
    calls = install(monkeypatch, FakeResponse(429, "wait"), FakeResponse(json_data={"ok": 1}))

    assert asyncio.run(cve.cve_get("projects")) == {"ok": 1}

    assert len(calls) == 2


def test_cve_get_does_not_retry_a_401(monkeypatch, configured, no_sleep):
    calls = install(monkeypatch, FakeResponse(401, "no"))

    with pytest.raises(cve.oh.SourceError, match="HTTP 401"):
        asyncio.run(cve.cve_get("projects"))

    assert len(calls) == 1


def test_cve_get_raises_after_repeated_server_errors(monkeypatch, configured, no_sleep):
    calls = install(monkeypatch, FakeResponse(503, "down"))

    with pytest.raises(cve.oh.SourceError, match="HTTP 503"):
        asyncio.run(cve.cve_get("projects"))

    assert len(calls) == 3


def test_cve_get_rejects_a_non_json_200(monkeypatch, configured, no_sleep):
    install(monkeypatch, FakeResponse(json_error=True))

    with pytest.raises(cve.oh.SourceError, match="did not return JSON"):
        asyncio.run(cve.cve_get("projects"))


def test_cve_get_retries_transport_errors(monkeypatch, configured, no_sleep):
    calls = install(monkeypatch, httpx.ConnectError("reset"), FakeResponse(json_data={"ok": 1}))

    assert asyncio.run(cve.cve_get("projects")) == {"ok": 1}
    assert len(calls) == 2


def test_find_project_and_target_requires_an_exact_name(monkeypatch):
    async def fake_get(path, params=None, timeout=40.0):
        return {
            "results": [
                {"name": "notexample.com", "id": 1, "project": "p1"},
                {"name": "Example.COM", "id": 2, "project": "p2"},
            ]
        }

    monkeypatch.setattr(cve, "cve_get", fake_get)

    target = asyncio.run(cve.find_project_and_target("example.com"))

    assert target == {"name": "Example.COM", "id": 2, "project": "p2"}


def test_find_project_and_target_returns_none_on_a_substring_only_match(monkeypatch):
    async def fake_get(path, params=None, timeout=40.0):
        return {"results": [{"name": "notexample.com", "id": 1, "project": "p1"}]}

    monkeypatch.setattr(cve, "cve_get", fake_get)

    assert asyncio.run(cve.find_project_and_target("example.com")) is None


def test_passive_enricher_labels_a_domain():
    enr = to_cvengine.DomainToSubdomainsCvengine(graph_service=MagicMock())

    assert enr.label_of(Domain(domain="acme.org")) == "acme.org"


def test_passive_enricher_reads_without_authorization_and_never_writes(monkeypatch):
    async def fake_find(domain):
        return {"name": domain, "id": 7, "project": "proj"}

    async def fake_get(path, params=None, timeout=40.0):
        assert path == "projects/proj/hosts"
        return {"results": [{"host": "www.acme.org"}, {"host": "acme.org"}]}

    async def no_post(*args, **kwargs):  # pragma: no cover - would fail the test
        raise AssertionError("passive read called the CVEngine write helper")

    monkeypatch.setattr(cve, "find_project_and_target", fake_find)
    monkeypatch.setattr(cve, "cve_get", fake_get)
    monkeypatch.setattr(to_scan_cvengine, "_cve_post", no_post)

    enr = to_cvengine.DomainToSubdomainsCvengine(graph_service=MagicMock())
    data = asyncio.run(enr.fetch(Domain(domain="acme.org")))

    assert data == [{"host": "www.acme.org"}, {"host": "acme.org"}]


def test_active_scan_enricher_refuses_without_authorized_yes(monkeypatch):
    called = {"post": False}

    async def fake_post(*args, **kwargs):  # pragma: no cover - gate must fire first
        called["post"] = True
        return {}

    monkeypatch.setattr(to_scan_cvengine, "_cve_post", fake_post)
    enr = to_scan_cvengine.DomainToScanCvengine(
        graph_service=MagicMock(), params={"authorized": "no"}
    )

    with pytest.raises(PermissionError, match="authorized"):
        asyncio.run(enr.fetch(Domain(domain="acme.org")))

    assert called["post"] is False


def test_active_scan_enricher_proceeds_with_authorized_yes(monkeypatch):
    async def fake_find(domain):
        return {"name": domain, "id": 7, "project": "proj"}

    calls = []

    async def fake_post(path, body, timeout=60.0):
        calls.append((path, body))
        return {"scan_id": "scan-1", "status": "running"}

    monkeypatch.setattr(cve, "find_project_and_target", fake_find)
    monkeypatch.setattr(to_scan_cvengine, "_cve_post", fake_post)
    enr = to_scan_cvengine.DomainToScanCvengine(
        graph_service=MagicMock(), params={"authorized": "yes", "mode": "passive"}
    )

    data = asyncio.run(enr.fetch(Domain(domain="acme.org")))

    assert data == {
        "project": "proj",
        "target_id": 7,
        "mode": "passive",
        "scan_id": "scan-1",
        "status": "running",
    }
    assert calls == [("projects/proj/targets/7/discover", {"mode": "passive"})]
