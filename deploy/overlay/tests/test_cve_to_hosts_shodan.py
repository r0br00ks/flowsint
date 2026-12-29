"""Unit tests for cve_to_hosts_shodan overlay enricher."""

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
    spec = importlib.util.spec_from_file_location("to_hosts_shodan", base / "cve/to_hosts_shodan.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_build_dedupes_and_caps():
    mod = _load()
    enr = mod.CveToHostsShodan()
    data = {
        "total": 3,
        "matches": [
            {"ip_str": "1.2.3.4", "port": 443},
            {"ip_str": "1.2.3.4", "port": 80},
            {"ip_str": "5.6.7.8", "port": 22},
            {"ip_str": ""},
        ],
    }
    out = enr.build(SimpleNamespace(cve_id="CVE-2024-3094"), data)
    assert [x.address for x in out] == ["1.2.3.4", "5.6.7.8"]
