"""Unit tests for cve_to_hosts_zoomeye overlay enricher."""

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
    spec = importlib.util.spec_from_file_location("to_hosts_zoomeye", base / "cve/to_hosts_zoomeye.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_build_dedupes_and_tags_zoomeye_matches():
    mod = _load()
    enr = mod.CveToHostsZoomEye()
    data = {
        "matches": [
            {"ip": "203.0.113.10", "portinfo": {"port": 554, "app": "Hikvision RTSP"}},
            {"ip": "203.0.113.10"},
            {"ip": "198.51.100.5", "portinfo": {"port": 5432, "app": "PostgreSQL"}},
            {"ip": ""},
        ]
    }
    out = enr.build(SimpleNamespace(cve_id="CVE-2024-3094"), data)
    assert [x.address for x in out] == ["203.0.113.10", "198.51.100.5"]
    assert out[0].finding_type == "vulnerable_host"
    assert out[0].device_type == "iot_camera"
    assert out[0].source == "ZoomEye"
    assert out[1].device_type == "database"
    assert "vulnerable_host" in out[1].title


def test_params_schema_and_multipage_fetch_cap():
    mod = _load()
    names = {p["name"] for p in mod.CveToHostsZoomEye.get_params_schema()}
    assert {"max_pages", "country", "port", "extra_query"}.issubset(names)

    calls = []

    async def fake_get(url, params=None, headers=None, ok=(200,), follow_redirects=True):
        assert follow_redirects is False
        calls.append((url, dict(params or {})))
        page = (params or {}).get("page", 1)
        return SimpleNamespace(
            status_code=200,
            json=lambda: {"total": 500, "matches": [{"ip": f"198.51.100.{page}", "portinfo": {"port": 443}}]},
        )

    oh = sys.modules["flowsint_enrichers.osint_http"]
    oh.env = lambda name, default="": "fake-key" if name == "ZOOMEYE_API_KEY" else default
    oh.get = fake_get
    oh.SourceError = RuntimeError

    # Asking for 10 pages must clamp to 5
    enr = mod.CveToHostsZoomEye(params={"max_pages": "10", "country": "de", "port": "8443", "extra_query": 'app:"nginx"'})
    res = asyncio.run(enr.fetch(SimpleNamespace(cve_id="CVE-2024-3094")))
    assert len(calls) == 5
    assert calls[0][1]["query"] == 'cve:"CVE-2024-3094" country:"DE" port:8443 app:"nginx"'
    assert len(res["matches"]) == 5
