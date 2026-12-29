"""Unit tests for cve_to_hosts_shodan overlay enricher."""

import asyncio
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
        "flowsint_enrichers.exposure_helpers",
        "flowsint_types",
        "flowsint_types.cve",
        "flowsint_types.ip",
    ):
        sys.modules.setdefault(mod_name, types.ModuleType(mod_name))

    class _FakeFetchEnricher:
        InputType = None
        OutputType = None

        def __init__(self, params=None):
            self.params = params or {}

    class _FakeIp:
        def __init__(self, address, **kwargs):
            self.address = address
            self.__dict__.update(kwargs)

    class _FakeCve:
        def __init__(self, cve_id):
            self.cve_id = cve_id

    base = pathlib.Path(__file__).resolve().parents[1] / "enrichers"
    eh_spec = importlib.util.spec_from_file_location("flowsint_enrichers.exposure_helpers", base / "exposure_helpers.py")
    eh_mod = importlib.util.module_from_spec(eh_spec)
    eh_spec.loader.exec_module(eh_mod)
    sys.modules["flowsint_enrichers.exposure_helpers"] = eh_mod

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


def test_build_dedupes_and_tags_finding_type():
    mod = _load()
    enr = mod.CveToHostsShodan()
    data = {
        "total": 3,
        "matches": [
            {"ip_str": "1.2.3.4", "port": 443, "product": "nginx", "version": "1.24.0"},
            {"ip_str": "1.2.3.4", "port": 80},
            {"ip_str": "5.6.7.8", "port": 161, "product": "Cisco IOS"},
            {"ip_str": ""},
        ],
    }
    out = enr.build(SimpleNamespace(cve_id="CVE-2024-3094"), data)
    assert [x.address for x in out] == ["1.2.3.4", "5.6.7.8"]
    assert out[0].finding_type == "vulnerable_host"
    assert out[0].device_type == "web_server"
    assert out[0].source == "Shodan"
    assert out[0].port == 443
    assert "vulnerable_host" in out[0].title
    assert out[1].device_type == "switch_router"


def test_params_schema_and_multipage_fetch():
    mod = _load()
    names = {p["name"] for p in mod.CveToHostsShodan.get_params_schema()}
    assert {"max_pages", "country", "port", "extra_query"}.issubset(names)

    calls = []

    async def fake_get(url, params=None, headers=None, ok=(200,), follow_redirects=True):
        calls.append((url, dict(params or {})))
        page = (params or {}).get("page", 1)
        return SimpleNamespace(
            status_code=200,
            json=lambda: {"total": 200, "matches": [{"ip_str": f"10.0.0.{page}", "port": 443}]},
        )

    oh = sys.modules["flowsint_enrichers.osint_http"]
    oh.env = lambda name, default="": "fake-key" if name == "SHODAN_API_KEY" else default
    oh.get = fake_get
    oh.SourceError = RuntimeError

    enr = mod.CveToHostsShodan(params={"max_pages": "2", "country": "us", "port": "443", "extra_query": 'org:"Acme"'})
    res = asyncio.run(enr.fetch(SimpleNamespace(cve_id="CVE-2024-3094")))
    assert len(calls) == 2
    assert calls[0][1]["page"] == 1
    assert calls[1][1]["page"] == 2
    assert calls[0][1]["query"] == 'vuln:CVE-2024-3094 country:US port:443 org:"Acme"'
    assert len(res["matches"]) == 2
