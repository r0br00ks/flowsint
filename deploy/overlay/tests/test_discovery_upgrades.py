"""Unit tests for Maltego-style discovery upgrades (devices, documents, CVE searchsploit)."""

import asyncio
import importlib.util
import pathlib
import sys
import types
from types import SimpleNamespace

ENRICHERS = pathlib.Path(__file__).resolve().parents[1] / "enrichers"


def _load_file(mod_name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(mod_name, ENRICHERS / rel_path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _install_stubs():
    for name in (
        "flowsint_enrichers",
        "flowsint_enrichers.osint_http",
        "flowsint_enrichers.osint_base",
        "flowsint_enrichers.registry",
        "flowsint_enrichers.kali_client",
        "flowsint_enrichers.domain",
        "flowsint_types",
        "flowsint_types.ip",
        "flowsint_types.cve",
        "flowsint_types.domain",
        "flowsint_types.organization",
        "flowsint_types.technology",
        "flowsint_types.finding",
    ):
        sys.modules[name] = types.ModuleType(name)

    class _FakeFetchEnricher:
        InputType = None
        OutputType = None

        def __init__(self, params=None):
            self.params = params or {}

    class _FakeNode:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    class _FakeFinding(_FakeNode):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            self.nodeLabel = kwargs.get("finding_id")

    sys.modules["flowsint_enrichers.osint_base"].FetchEnricher = _FakeFetchEnricher
    sys.modules["flowsint_enrichers.registry"].flowsint_enricher = lambda cls: cls
    sys.modules["flowsint_enrichers.kali_client"].run_kali_tool = lambda *a, **k: asyncio.sleep(0, {"parsed": []})
    sys.modules["flowsint_enrichers.osint_http"].SourceError = RuntimeError
    sys.modules["flowsint_enrichers.osint_http"].env = lambda k, d="": d

    sys.modules["flowsint_types.ip"].Ip = _FakeNode
    sys.modules["flowsint_types.cve"].Cve = _FakeNode
    sys.modules["flowsint_types.domain"].Domain = _FakeNode
    sys.modules["flowsint_types.organization"].Organization = _FakeNode
    sys.modules["flowsint_types.technology"].Technology = _FakeNode
    sys.modules["flowsint_types.finding"].Finding = _FakeFinding

    _load_file("flowsint_enrichers.exposure_helpers", "exposure_helpers.py")
    _load_file("flowsint_enrichers.device_search_base", "device_search_base.py")
    _load_file("flowsint_enrichers.domain.to_documents", "domain/to_documents.py")


def test_classify_device_types():
    _install_stubs()
    eh = sys.modules["flowsint_enrichers.exposure_helpers"]
    assert eh.classify_device(port=554, product="RTSP") == "iot_camera"
    assert eh.classify_device(port=443, product="Cisco IOS XE") == "switch_router"
    assert eh.classify_device(port=161, product="SNMP") == "switch_router"
    assert eh.classify_device(port=5432, product="PostgreSQL") == "database"
    assert eh.classify_device(port=443, product="nginx") == "web_server"
    assert eh.classify_device(port=2222, product="CustomDaemon") == "exposed_host"
    assert eh.parse_max_pages("99") == 5
    assert eh.parse_max_pages("0") == 1
    assert eh.parse_max_pages("bad") == 1


def test_org_domain_tech_device_enrichers():
    _install_stubs()
    org_s = _load_file("org_dev_shodan", "organization/to_devices_shodan.py")
    org_z = _load_file("org_dev_zoomeye", "organization/to_devices_zoomeye.py")
    dom_s = _load_file("dom_dev_shodan", "domain/to_devices_shodan.py")
    dom_z = _load_file("dom_dev_zoomeye", "domain/to_devices_zoomeye.py")
    tech_s = _load_file("tech_dev_shodan", "technology/to_devices_shodan.py")
    tech_z = _load_file("tech_dev_zoomeye", "technology/to_devices_zoomeye.py")

    org = SimpleNamespace(name="Acme Corp")
    dom = SimpleNamespace(domain="acme.example")
    tech = SimpleNamespace(name="nginx", version="1.24.0")

    assert org_s.OrganizationToDevicesShodan().base_query(org) == 'org:"Acme Corp"'
    assert org_z.OrganizationToDevicesZoomEye().base_query(org) == 'org:"Acme Corp"'
    assert dom_s.DomainToDevicesShodan().base_query(dom) == 'hostname:"acme.example"'
    assert dom_z.DomainToDevicesZoomEye().base_query(dom) == 'hostname:"acme.example"'
    assert tech_s.TechnologyToDevicesShodan().base_query(tech) == 'product:"nginx" "1.24.0"'
    assert tech_z.TechnologyToDevicesZoomEye().base_query(tech) == 'app:"nginx" "1.24.0"'

    # Free-form query_override wins over default query
    enr = org_s.OrganizationToDevicesShodan(params={"query_override": 'title:"Admin" port:8443'})
    assert enr._effective_query(org) == 'title:"Admin" port:8443'

    out = enr.build(
        org,
        {
            "query": 'title:"Admin" port:8443',
            "matches": [
                {"ip_str": "192.0.2.1", "port": 161, "product": "MikroTik RouterOS"},
                {"ip_str": "192.0.2.2", "port": 554, "product": "Hikvision Camera"},
                {"ip_str": "192.0.2.3", "port": 443, "product": "Apache"},
            ],
        },
    )
    assert [x.finding_type for x in out] == ["switch_router", "iot_camera", "web_server"]
    assert all(x.source == "Shodan" for x in out)
    assert "[switch_router]" in out[0].title


def test_domain_and_org_to_documents():
    _install_stubs()
    dom_docs = sys.modules["flowsint_enrichers.domain.to_documents"]
    org_docs = _load_file("org_to_docs", "organization/to_documents.py")

    html = (
        '<a href="/files/report.pdf">Report</a>'
        '<a href="https://acme.example/docs/budget.xlsx?v=1">Budget</a>'
        '<a href="https://other.example/evil.pdf">External</a>'
        '<loc>https://sub.acme.example/slides.pptx</loc>'
        'Plain https://acme.example/notes.docx text'
    )
    urls = dom_docs._extract_doc_urls_from_text(html, "https://acme.example/", "acme.example")
    assert len(urls) == 4
    assert all("other.example" not in u for u in urls)

    enr = dom_docs.DomainToDocuments()
    out = enr.build(
        SimpleNamespace(domain="acme.example"),
        {
            "docs": [
                ("https://acme.example/files/report.pdf", "Wayback Machine", "2026-01-10"),
                ("https://acme.example/files/report.pdf", "urlscan.io", None),
                ("https://acme.example/docs/budget.xlsx?v=1", "sitemap.xml", None),
            ]
        },
    )
    assert len(out) == 2
    f1, rel1 = out[0]
    f2, rel2 = out[1]
    assert rel1 == "HAS_DOCUMENT" and rel2 == "HAS_DOCUMENT"
    assert f1.finding_type == "document" and f1.extension == "PDF"
    assert f1.title.startswith("[document/PDF]")
    assert f1.source == "Wayback Machine"
    assert f2.finding_type == "document" and f2.extension == "XLSX"
    assert f2.title.startswith("[document/XLSX]")

    # Organization companion enricher also builds typed findings
    org_enr = org_docs.OrganizationToDocuments()
    org_out = org_enr.build(
        SimpleNamespace(name="Acme"),
        {"docs": [("https://acme.example/deck.pptx", "urlscan.io", "2026-02-01")]},
    )
    assert len(org_out) == 1
    assert org_out[0][0].finding_type == "document"
    assert org_out[0][0].extension == "PPTX"


def test_cve_to_exploits_searchsploit():
    _install_stubs()
    mod = _load_file("cve_to_exploits_searchsploit", "cve/to_exploits_searchsploit.py")
    enr = mod.CveToExploitsSearchsploit()
    cve = SimpleNamespace(cve_id="CVE-2021-41773")
    out = enr.build(
        cve,
        {
            "cve_id": "CVE-2021-41773",
            "exploits": [
                {
                    "EDB-ID": "50383",
                    "Title": "Apache HTTP Server 2.4.49 - Path Traversal",
                    "Platform": "multiple",
                    "Type": "webapps",
                    "Date_Published": "2021-10-05",
                }
            ],
        },
    )
    assert len(out) == 1
    finding, rel = out[0]
    assert rel == "HAS_EXPLOIT"
    assert finding.finding_type == "exploit"
    assert finding.edb_id == "50383"
    assert finding.platform == "multiple"
    assert finding.exploit_type == "webapps"
    assert finding.source == "searchsploit"
    assert finding.title.startswith("[exploit] EDB-50383")
    assert finding.url == "https://www.exploit-db.com/exploits/50383"

    empty = enr.build(cve, {"cve_id": "CVE-2021-41773", "exploits": []})
    assert len(empty) == 1
    assert empty[0][0].severity == "Info"
    assert empty[0][0].finding_type == "exploit"
