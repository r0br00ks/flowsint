"""Test harness for the deploy/overlay enrichers.

deploy/Dockerfile.api copies deploy/overlay/enrichers and deploy/overlay/types into the installed flowsint
packages, so the overlay modules import as `flowsint_enrichers.<module>` and `flowsint_types.<module>`. Here the
two overlay directories are appended to those packages' search path instead, which makes the same imports resolve
without touching the upstream tree.

Run from the repo root:  python -m pytest deploy/overlay/tests -q
Needs the imports flowsint_core pulls in (pydantic[email], httpx, neo4j, celery, ...). No network is used: the
HTTP helpers are replaced by stubs that fail the test if anything reaches them.
"""

import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

ROOT = Path(__file__).resolve().parents[3]
OVERLAY = Path(__file__).resolve().parents[1]

# flowsint_core refuses to import without these. Dummy values: nothing in these tests connects anywhere.
for _name, _value in {
    "AUTH_SECRET": "test-secret",
    "NEO4J_URI_BOLT": "bolt://127.0.0.1:7687",
    "NEO4J_USERNAME": "neo4j",
    "NEO4J_PASSWORD": "test-password",
    "DATABASE_URL": "postgresql://flowsint:flowsint@127.0.0.1:5432/flowsint",
    "REDIS_URL": "redis://127.0.0.1:6379/0",
}.items():
    os.environ.setdefault(_name, _value)

for _src in ("flowsint-types/src", "flowsint-core/src", "flowsint-enrichers/src"):
    _path = str(ROOT / _src)
    if _path not in sys.path:
        sys.path.insert(0, _path)

import flowsint_enrichers  # noqa: E402
import flowsint_types  # noqa: E402

for _package, _extra in ((flowsint_enrichers, OVERLAY / "enrichers"), (flowsint_types, OVERLAY / "types")):
    if str(_extra) not in list(_package.__path__):
        _package.__path__.append(str(_extra))


class SilentLogger:
    """Stands in for flowsint's Logger, which would queue celery events and write to postgres."""

    calls: List[Tuple[str, str, Dict[str, Any]]] = []

    @classmethod
    def _log(cls, level: str, sketch_id: Any, message: Dict[str, Any]) -> None:
        cls.calls.append((level, str(sketch_id), message))

    @classmethod
    def info(cls, sketch_id: Any, message: Dict[str, Any]) -> None:
        cls._log("info", sketch_id, message)

    @classmethod
    def error(cls, sketch_id: Any, message: Dict[str, Any]) -> None:
        cls._log("error", sketch_id, message)

    @classmethod
    def warn(cls, sketch_id: Any, message: Dict[str, Any]) -> None:
        cls._log("warn", sketch_id, message)

    @classmethod
    def debug(cls, sketch_id: Any, message: Dict[str, Any]) -> None:
        cls._log("debug", sketch_id, message)

    @classmethod
    def completed(cls, sketch_id: Any, message: Dict[str, Any]) -> None:
        cls._log("completed", sketch_id, message)


# Must happen before the overlay modules import Logger from that module.
import flowsint_core.core.logger as _logger_module  # noqa: E402

_logger_module.Logger = SilentLogger

from flowsint_enrichers import osint_http as oh  # noqa: E402


class FakeGraph:
    """Records what an enricher writes instead of talking to Neo4j."""

    def __init__(self) -> None:
        self.nodes: List[Any] = []
        self.relationships: List[Tuple[str, str, str]] = []
        self.messages: List[str] = []

    def create_node_from_flowsint_type(self, node_obj: Any) -> None:
        self.nodes.append(node_obj)

    def create_relationship(self, from_obj: Any, to_obj: Any, rel_label: str) -> None:
        self.relationships.append((str(from_obj.nodeLabel), str(to_obj.nodeLabel), rel_label))

    def log_graph_message(self, message: str) -> None:
        self.messages.append(message)

    def flush(self) -> None:
        pass


@pytest.fixture
def graph() -> FakeGraph:
    return FakeGraph()


@pytest.fixture
def make_enricher(graph: FakeGraph):
    """Builds an enricher wired to the fake graph; no Neo4j, no vault, params exactly as given."""

    def _make(cls: Any, params: Dict[str, Any] | None = None) -> Any:
        return cls(sketch_id="sketch", scan_id="scan", params=dict(params or {}), graph_service=graph)

    return _make


@pytest.fixture(autouse=True)
def _reset_loggers() -> None:
    """Clear the logger stand-in before each test so assertions never see a prior test's entries."""
    SilentLogger.calls.clear()


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> List[float]:
    """Fails any test that reaches the network, and records the sleeps the rate limiters ask for.

    Autouse: every test is blocked from the real network by default. A test that needs to exercise
    the real helpers (against a stubbed transport) restores them explicitly, after this fixture has
    run, so the block only ever protects tests that forget to stub.
    """
    slept: List[float] = []

    def _blocked(name: str):
        async def _fail(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError(f"osint_http.{name} was called: tests must stub the HTTP helpers")

        return _fail

    for name in ("get", "post", "get_json", "post_json"):
        monkeypatch.setattr(oh, name, _blocked(name))

    async def _record_sleep(seconds: float) -> None:
        slept.append(float(seconds))

    monkeypatch.setattr(oh.asyncio, "sleep", _record_sleep)
    return slept
