"""Unit tests for cve_to_hosts_zoomeye overlay enricher."""

import importlib.util
import pathlib
import sys
import types
from types import SimpleNamespace


def _install_stubs():
    for mod_name in (
        "flowsint_enrichers",
        "flowsint_enrichers.osint_http",
        "flowsint_enrichers.osint_base",
        "flowsint_enrichers.registry",
        "flowsint_types",
        "flowsint_types.cve",
        "flowsint_types.ip",
    ):
        sys.modules.setdefault(mod_name, types.ModuleType(mod_name))

    class _FakeFetchEnricher:
        InputType = None
        OutputType = None

    class _FakeIp:
        def __init__(self, address):
            self.address = address

    class _FakeCve:
        def __init__(self, cve_id):
            self.cve_id = cve_id

    sys.modules["flowsint_enrichers.osint_base"].FetchEnricher = _FakeFetchEnricher
    sys.modules["flowsint_enrichers.registry"].flowsint_enricher = lambda cls: cls
    sys.modules["flowsint_types.ip"].Ip = _FakeIp
    sys.modules["flowsint_types.cve"].Cve = _FakeCve


def _load():
    _install_stubs()
    base = pathlib.Path(__file__).resolve().parents[1] / "enrichers"
    spec = importlib.util.spec_from_file_location("to_hosts_zoomeye", base / "cve/to_hosts_zoomeye.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_build_dedupes_zoomeye_matches():
    mod = _load()
    enr = mod.CveToHostsZoomEye()
    data = {
        "matches": [
            {"ip": "203.0.113.10"},
            {"ip": "203.0.113.10"},
            {"ip": "198.51.100.5"},
            {"ip": ""},
        ]
    }
    out = enr.build(SimpleNamespace(cve_id="CVE-2024-3094"), data)
    assert [x.address for x in out] == ["203.0.113.10", "198.51.100.5"]
