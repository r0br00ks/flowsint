"""Unit tests for Technology reconnaissance enrichers (searchsploit + endoflife.date)."""

import asyncio
import importlib.util
import pathlib
import sys
import types
from types import SimpleNamespace


def _install_stubs():
    """Minimal stubs so overlay enrichers can be unit-tested without Neo4j/Celery."""
    if "flowsint_enrichers.osint_base" in sys.modules:
        return

    class _FakeFetchEnricher:
        InputType = None
        OutputType = None

    class _FakeFinding:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)
            self.nodeLabel = kwargs.get("finding_id")

    class _FakeTech:
        def __init__(self, name="", version=None):
            self.name = name
            self.version = version

    for mod_name in (
        "flowsint_enrichers",
        "flowsint_enrichers.osint_base",
        "flowsint_enrichers.registry",
        "flowsint_enrichers.kali_client",
        "flowsint_types",
        "flowsint_types.finding",
        "flowsint_types.technology",
    ):
        sys.modules.setdefault(mod_name, types.ModuleType(mod_name))

    sys.modules["flowsint_enrichers.osint_base"].FetchEnricher = _FakeFetchEnricher
    sys.modules["flowsint_enrichers.registry"].flowsint_enricher = lambda cls: cls
    sys.modules["flowsint_enrichers.kali_client"].run_kali_tool = lambda *a, **k: asyncio.sleep(0, {"parsed": []})
    sys.modules["flowsint_types.finding"].Finding = _FakeFinding
    sys.modules["flowsint_types.technology"].Technology = _FakeTech


def _load(rel_path: str, name: str):
    _install_stubs()
    base = pathlib.Path(__file__).resolve().parents[1] / "enrichers"
    spec = importlib.util.spec_from_file_location(name, base / rel_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_searchsploit_query_and_build():
    mod = _load("technology/to_exploits_searchsploit.py", "to_exploits_searchsploit")
    tech = SimpleNamespace(name="Apache httpd", version="2.4.49")
    assert mod._query_for_technology(tech) == "Apache httpd 2.4.49"

    enr = mod.TechnologyToExploitsSearchsploit()
    out = enr.build(
        tech,
        {
            "query": "Apache httpd 2.4.49",
            "exploits": [{"EDB-ID": "50383", "Title": "Apache HTTP Server 2.4.49 - Path Traversal"}],
        },
    )
    assert len(out) == 1
    finding, rel = out[0]
    assert rel == "HAS_EXPLOIT"
    assert finding.finding_id == "edb-50383"
    assert finding.severity == "High"
    assert finding.url == "https://www.exploit-db.com/exploits/50383"


def test_searchsploit_no_results_info_node():
    mod = _load("technology/to_exploits_searchsploit.py", "to_exploits_searchsploit")
    tech = SimpleNamespace(name="CustomApp", version="1.0")
    enr = mod.TechnologyToExploitsSearchsploit()
    out = enr.build(tech, {"query": "CustomApp 1.0", "exploits": []})
    assert len(out) == 1
    finding, rel = out[0]
    assert rel == "HAS_EXPLOIT"
    assert finding.severity == "Info"
    assert finding.finding_id.startswith("edb-none-")


def test_eol_slug_match_and_build():
    mod = _load("technology/to_eol.py", "to_eol")
    assert mod._slug_for_product("PostgreSQL") == "postgresql"
    assert mod._slug_for_product("Apache httpd") == "apache"

    cycles = [
        {"cycle": "17", "latest": "17.2", "eol": False},
        {"cycle": "12", "latest": "12.22", "eol": "2024-11-21"},
    ]
    matched = mod._match_cycle(cycles, "12.19")
    assert matched is not None and matched["cycle"] == "12"
    assert mod._is_eol(matched["eol"]) is True

    tech = SimpleNamespace(name="PostgreSQL", version="12.19")
    enr = mod.TechnologyToEol()
    out = enr.build(tech, {"slug": "postgresql", "cycle": matched, "latest": "17.2", "url": "https://endoflife.date/postgresql"})
    assert len(out) == 1
    finding, rel = out[0]
    assert rel == "HAS_EOL_STATUS"
    assert finding.finding_id == "eol-postgresql-12"
    assert finding.severity == "Medium"
    assert "EOL" in finding.title
