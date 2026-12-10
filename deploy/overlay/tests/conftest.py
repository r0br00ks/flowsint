"""Test bootstrap for deploy/overlay.

The overlay files are not importable from the repo as-is: the API image copies
``deploy/overlay/enrichers/`` into ``flowsint_enrichers`` and
``deploy/overlay/types/`` into ``flowsint_types`` (see deploy/Dockerfile.api).
These tests reproduce that layout in-process without copying anything: the
workspace ``src`` directories go on ``sys.path`` and the overlay directory is
appended to the already-imported ``flowsint_enrichers`` package's search path.

No network is used here. Individual tests mock every HTTP client, socket and
database call.
"""

import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
OVERLAY = Path(__file__).resolve().parents[1]

# Import the workspace packages the same way `uv run` would inside a member.
for package in ("flowsint-types", "flowsint-core", "flowsint-enrichers"):
    src = str(REPO_ROOT / package / "src")
    if src not in sys.path:
        sys.path.insert(0, src)

# flowsint_core's logger pulls in database modules that read these at import
# time. Dummy values only; every connection remains lazy and is mocked in tests.
os.environ.setdefault("AUTH_SECRET", "overlay-tests-only")
os.environ.setdefault("NEO4J_URI_BOLT", "bolt://127.0.0.1:7687")
os.environ.setdefault("NEO4J_USERNAME", "neo4j")
os.environ.setdefault("NEO4J_PASSWORD", "overlay-tests-only")
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:6379/0")

import flowsint_enrichers  # noqa: E402  (must follow the sys.path setup)
import flowsint_types  # noqa: E402


def _add_overlay_modules() -> None:
    """Make `flowsint_enrichers.<overlay module>` and `flowsint_types.<type>` resolve."""
    for package, directory in (
        (flowsint_enrichers, OVERLAY / "enrichers"),
        (flowsint_types, OVERLAY / "types"),
    ):
        entry = str(directory)
        if entry not in package.__path__:
            package.__path__.append(entry)


_add_overlay_modules()


class NoopLogger:
    """Stand-in for flowsint_core's DB-backed Logger."""

    messages: list = []

    @classmethod
    def _record(cls, level: str, args: tuple, kwargs: dict) -> None:
        payload = args[-1] if args else kwargs
        cls.messages.append((level, payload))

    @classmethod
    def info(cls, *args, **kwargs):
        cls._record("info", args, kwargs)

    @classmethod
    def error(cls, *args, **kwargs):
        cls._record("error", args, kwargs)

    @classmethod
    def warn(cls, *args, **kwargs):
        cls._record("warn", args, kwargs)

    @classmethod
    def debug(cls, *args, **kwargs):
        cls._record("debug", args, kwargs)


@pytest.fixture(autouse=True)
def silence_logger(monkeypatch):
    """Never let a test reach the real Log table.

    Modules do ``from flowsint_core.core.logger import Logger`` at import time,
    so patching the class in its home module would come too late. Patch every
    overlay module that holds its own reference instead.
    """
    NoopLogger.messages = []
    import importlib

    for module_name in (
        "flowsint_enrichers.machine_base",
        "flowsint_enrichers.osint_base",
        "flowsint_enrichers.domain.to_entities_in_properties",
        "flowsint_enrichers.domain.to_cvengine",
        "flowsint_enrichers.domain.to_scan_cvengine",
        "flowsint_enrichers.website.to_test_redwitness",
    ):
        module = sys.modules.get(module_name)
        if module is None:
            module = importlib.import_module(module_name)
        if hasattr(module, "Logger"):
            monkeypatch.setattr(module, "Logger", NoopLogger)
    return NoopLogger


@pytest.fixture
def graph():
    """A graph service stand-in: records calls, talks to nothing."""
    from unittest.mock import MagicMock

    return MagicMock()
