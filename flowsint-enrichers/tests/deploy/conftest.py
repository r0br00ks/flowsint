import pytest


@pytest.fixture(autouse=True)
def isolated_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    """Loading a patched enricher re-runs @flowsint_enricher; keep the global registry clean."""
    from flowsint_enrichers.registry import ENRICHER_REGISTRY

    monkeypatch.setattr(
        ENRICHER_REGISTRY, "_enrichers", dict(ENRICHER_REGISTRY._enrichers)
    )
