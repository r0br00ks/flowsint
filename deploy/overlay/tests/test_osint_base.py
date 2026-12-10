"""Unit tests for the shared enricher bases (osint_base.py): batch isolation and the active gate."""

import asyncio
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

import pytest

from flowsint_enrichers.osint_base import ActiveEnricher, FetchEnricher, ParamsEnricher
from flowsint_types.domain import Domain
from flowsint_types.ip import Ip


class FakeFetch(FetchEnricher):
    InputType = Domain
    OutputType = Ip
    RELATIONSHIP = "RESOLVES_TO"
    SOURCE = "fake-source"

    @classmethod
    def name(cls) -> str:
        return "fake_fetch"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return [{"name": "mode", "type": "string", "description": "x", "required": False, "default": "a"}]

    def label_of(self, item: Any) -> str:
        return item.domain

    async def fetch(self, item: Any) -> Any:
        if item.domain.startswith("bad"):
            raise RuntimeError("upstream refused")
        return {"label": item.domain}

    def build(self, item: Any, data: Any) -> List[Any]:
        if data is None:
            return []
        if item.domain.startswith("tuple"):
            return [(Ip(address="8.8.8.8"), "CUSTOM_REL")]
        return [Ip(address="1.1.1.1")]


class FakeActive(ActiveEnricher):
    InputType = Domain
    OutputType = Ip
    SOURCE = "fake-active"

    @classmethod
    def name(cls) -> str:
        return "fake_active"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return [cls.authorized_param()]

    def label_of(self, item: Any) -> str:
        return item.domain

    async def fetch(self, item: Any) -> Any:
        self.require_authorized()
        return {"ok": True}

    def build(self, item: Any, data: Any) -> List[Any]:
        return [Ip(address="9.9.9.9")] if data else []


def fetch_enricher(**params):
    return FakeFetch(sketch_id="sketch-1", scan_id="scan-1", graph_service=MagicMock(), params=params)


def test_scan_isolates_a_failing_input_from_the_rest():
    enr = fetch_enricher()
    data = [Domain(domain="acme.org"), Domain(domain="bad.acme.org")]

    results = asyncio.run(enr.scan(data))

    assert results[0]["ok"] is True and results[0]["item"].domain == "acme.org"
    assert results[1]["ok"] is False and results[1]["data"] is None


def test_postprocess_creates_nodes_and_the_configured_relationship():
    enr = fetch_enricher()
    results = [{"item": Domain(domain="acme.org"), "data": {"label": "acme.org"}, "ok": True}]

    out = enr.postprocess(results)

    assert len(out) == 1 and isinstance(out[0], Ip)
    assert enr.graph_service.create_node_from_flowsint_type.call_count == 2
    _, kwargs = enr.graph_service.create_relationship.call_args
    assert kwargs["rel_label"] == "RESOLVES_TO"


def test_postprocess_uses_a_relationship_returned_as_a_tuple():
    enr = fetch_enricher()
    results = [{"item": Domain(domain="tuple.acme.org"), "data": {"label": "x"}, "ok": True}]

    enr.postprocess(results)

    _, kwargs = enr.graph_service.create_relationship.call_args
    assert kwargs["rel_label"] == "CUSTOM_REL"


def test_postprocess_skips_failed_inputs_entirely():
    enr = fetch_enricher()
    results = [{"item": Domain(domain="bad.acme.org"), "data": None, "ok": False}]

    assert enr.postprocess(results) == []
    enr.graph_service.create_node_from_flowsint_type.assert_not_called()


def test_params_enricher_passes_its_schema_to_the_base_class():
    enr = fetch_enricher(mode="a")

    assert "mode" in enr.ParamsModel.model_fields
    assert enr.params_schema[0]["name"] == "mode"


def test_active_enricher_defaults_to_refusing():
    enr = FakeActive(graph_service=MagicMock())

    assert enr.params.get("authorized") is None
    with pytest.raises(PermissionError, match="authorized"):
        enr.require_authorized()


@pytest.mark.parametrize("value", ["no", "", "true", "YES", "1"])
def test_active_enricher_refuses_anything_but_the_exact_yes(value):
    enr = FakeActive(graph_service=MagicMock(), params={"authorized": value})

    with pytest.raises(PermissionError):
        enr.require_authorized()


def test_active_enricher_allows_exactly_yes():
    enr = FakeActive(graph_service=MagicMock(), params={"authorized": "yes"})

    assert enr.require_authorized() is None
    assert asyncio.run(enr.fetch(Domain(domain="acme.org"))) == {"ok": True}


def test_authorized_param_is_a_no_default_select():
    schema = ActiveEnricher.authorized_param()

    assert schema["name"] == "authorized"
    assert schema["default"] == "no"
    assert schema["required"] is False
    assert {option["value"] for option in schema["options"]} == {"no", "yes"}


def test_scan_through_the_active_enricher_still_records_the_refusal_as_a_failed_item():
    """The gate raises inside fetch; the batch wrapper turns it into ok=False, it is not swallowed."""
    enr = FakeActive(graph_service=MagicMock(), params={"authorized": "no"})

    results = asyncio.run(enr.scan([Domain(domain="acme.org")]))

    assert results == [{"item": results[0]["item"], "data": None, "ok": False}]


def test_redwitness_active_enricher_gate_blocks_before_any_http(monkeypatch):
    from flowsint_enrichers.website import to_test_redwitness as rw
    from flowsint_types.website import Website

    monkeypatch.setenv("REDWITNESS_CI_TOKEN", "a-token-that-must-not-be-reached")
    enr = rw.WebsiteToTestRedwitness(
        graph_service=MagicMock(),
        params={"authorized": "no", "scope_id": "scope-1"},
    )

    with pytest.raises(PermissionError, match="authorized"):
        asyncio.run(enr.fetch(Website(url="https://bot.acme.org")))


def test_redwitness_active_enricher_passes_the_gate_then_checks_its_token(monkeypatch):
    from flowsint_enrichers.website import to_test_redwitness as rw
    from flowsint_types.website import Website

    monkeypatch.delenv("REDWITNESS_CI_TOKEN", raising=False)
    enr = rw.WebsiteToTestRedwitness(
        graph_service=MagicMock(),
        params={"authorized": "yes", "scope_id": "scope-1"},
    )

    with pytest.raises(rw.oh.SourceError, match="REDWITNESS_CI_TOKEN"):
        asyncio.run(enr.fetch(Website(url="https://bot.acme.org")))
