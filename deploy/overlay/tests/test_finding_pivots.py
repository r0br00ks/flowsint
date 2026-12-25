"""Tests for Phase 1 Finding pivot enrichers."""

import asyncio
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest

from flowsint_enrichers.finding import to_cve_context, to_entities, to_triage_llm, to_verify_http
from flowsint_types.cve import Cve
from flowsint_types.domain import Domain
from flowsint_types.email import Email
from flowsint_types.finding import Finding
from flowsint_types.ip import Ip
from flowsint_types.technology import Technology
from flowsint_types.website import Website


def test_finding_to_entities_spawns_lookalikes_cves_ips_and_skips_reference_hosts() -> None:
    f = Finding(
        finding_id="lookalike-trupanion.com",
        title="32 lookalike TLD domain(s) resolve for trupanion.com",
        severity="Medium",
        status="Open",
        cve="CVE-2024-12345",
        component="nginx",
        component_version="1.25.0",
        url="https://nvd.nist.gov/vuln/detail/CVE-2024-12345",
        source="DNS lookalike check",
        lookalikes="trupanion.net, trupanion.org, trupanion.co",
        notes="Contact security@trupanion.com or check https://portal.trupanion.com/login on 8.8.8.8",
    )

    enr = to_entities.FindingToEntities(sketch_id="s1", scan_id="c1", graph_service=MagicMock())
    scanned = asyncio.run(enr.scan([f]))
    created = enr.postprocess(scanned)

    cves = {x.cve_id for x in created if isinstance(x, Cve)}
    domains = {x.domain for x in created if isinstance(x, Domain)}
    urls = {str(x.url) for x in created if isinstance(x, Website)}
    ips = {x.address for x in created if isinstance(x, Ip)}
    emails = {x.email for x in created if isinstance(x, Email)}
    techs = {x.name for x in created if isinstance(x, Technology)}

    assert cves == {"CVE-2024-12345"}
    assert {"trupanion.net", "trupanion.org", "trupanion.co", "trupanion.com", "portal.trupanion.com"} <= domains
    assert "nvd.nist.gov" not in domains
    assert any("portal.trupanion.com/login" in u for u in urls)
    assert not any("nvd.nist.gov" in u for u in urls)
    assert "8.8.8.8" in ips
    assert "security@trupanion.com" in emails
    assert "nginx" in techs


def test_finding_to_cve_context_enriches_epss_and_kev(monkeypatch) -> None:
    async def fake_kev() -> Dict[str, Dict[str, Any]]:
        return {
            "CVE-2024-99999": {
                "cveID": "CVE-2024-99999",
                "vendorProject": "Acme",
                "product": "Gateway",
                "vulnerabilityName": "Acme RCE",
                "dateAdded": "2024-05-01",
                "knownRansomwareCampaignUse": "Known",
            }
        }

    async def fake_epss(_url: str, params: Dict[str, Any] = None, **_kw: Any) -> Dict[str, Any]:
        return {"data": [{"cve": params["cve"], "epss": "0.85", "percentile": "0.99"}]}

    monkeypatch.setattr(to_cve_context, "_kev_index", fake_kev)
    monkeypatch.setattr(to_cve_context.oh, "get_json", fake_epss)

    f = Finding(
        finding_id="f-cve-1",
        title="Detected CVE-2024-99999 on edge gateway",
        severity="High",
        source="Scanner",
    )
    enr = to_cve_context.FindingToCveContext(sketch_id="s1", scan_id="c1", graph_service=MagicMock())
    scanned = asyncio.run(enr.scan([f]))
    created = enr.postprocess(scanned)

    cves = [x for x in created if isinstance(x, Cve)]
    kev_findings = [x for x in created if isinstance(x, Finding)]
    assert len(cves) == 1
    assert cves[0].cve_id == "CVE-2024-99999"
    assert cves[0].exploited_in_the_wild is True
    assert cves[0].severity == "critical"
    assert len(kev_findings) == 1
    assert kev_findings[0].severity == "Critical"


def test_finding_to_triage_llm_builds_triaged_finding(monkeypatch) -> None:
    async def fake_llm(_payload: Dict[str, Any]) -> Dict[str, str]:
        return {
            "mitre_tactic": "TA0042 Resource Development",
            "mitre_technique": "T1583.001 Acquire Infrastructure: Domains",
            "exploitability": "Medium",
            "summary": "Lookalike domains could be used for phishing.",
            "verification_steps": "dig +short trupanion.net",
            "next_pivots": "Run RDAP WHOIS and urlscan on lookalike domains.",
            "remediation": "Monitor and defensively register high-risk lookalikes.",
        }

    monkeypatch.setattr(to_triage_llm, "_triage_with_llm", fake_llm)

    f = Finding(finding_id="lookalike-trupanion.com", title="32 lookalike TLD domain(s)", severity="Medium")
    enr = to_triage_llm.FindingToTriageLlm(sketch_id="s1", scan_id="c1", graph_service=MagicMock())
    scanned = asyncio.run(enr.scan([f]))
    created = enr.postprocess(scanned)

    assert len(created) == 1
    triaged = created[0]
    assert triaged.finding_id == "triage-lookalike-trupanion.com"
    assert triaged.status == "Triaged"
    assert triaged.severity == "Medium"
    assert "T1583.001" in (triaged.title or "")


def test_finding_to_verify_http_requires_authorization_and_probes_when_authorized(monkeypatch) -> None:
    f = Finding(
        finding_id="takeover-sub",
        title="Potential takeover on sub.example.com",
        severity="High",
        lookalikes="sub.example.com",
    )

    # Without authorized=yes -> refuses cleanly (ok=False, 0 created)
    enr_denied = to_verify_http.FindingToVerifyHttp(sketch_id="s1", scan_id="c1", graph_service=MagicMock(), params={})
    scanned_denied = asyncio.run(enr_denied.scan([f]))
    assert scanned_denied[0]["ok"] is False
    assert enr_denied.postprocess(scanned_denied) == []

    # With authorized=yes -> probes and creates Website + Confirmed Finding
    async def fake_probe(_client: Any, url: str) -> Dict[str, Any]:
        return {"url": url, "final_url": url, "status": 200, "server": "nginx", "reachable": True}

    monkeypatch.setattr(to_verify_http, "_probe_url", fake_probe)
    enr_ok = to_verify_http.FindingToVerifyHttp(
        sketch_id="s1", scan_id="c1", graph_service=MagicMock(), params={"authorized": "yes"}
    )
    scanned_ok = asyncio.run(enr_ok.scan([f]))
    created = enr_ok.postprocess(scanned_ok)
    assert any(isinstance(x, Website) for x in created)
    verify_findings = [x for x in created if isinstance(x, Finding)]
    assert len(verify_findings) == 1
    assert verify_findings[0].status == "Confirmed"
