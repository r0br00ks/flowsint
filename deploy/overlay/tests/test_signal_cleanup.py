"""Tests for signal cleanup: apex-only email security, no passing Findings, and top-N subdomain ranking."""

import asyncio

from flowsint_enrichers import dns_doh
from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.domain.to_email_security import DomainToEmailSecurity
from flowsint_enrichers.domain.to_subdomains_passive import DomainToSubdomainsPassive
from flowsint_types.domain import Domain


def test_email_security_skips_non_mail_subdomains_and_passing_checks(make_enricher, monkeypatch) -> None:
    async def fake_query(name, rtype, dnssec=False):
        n = name.lower()
        if n == "trupanion.com" and rtype == "TXT":
            return ([{"type": "TXT", "data": '"v=spf1 include:_spf.google.com -all"'}], False)
        if n == "_dmarc.trupanion.com" and rtype == "TXT":
            return ([{"type": "TXT", "data": '"v=DMARC1; p=reject; rua=mailto:dmarc@trupanion.com"'}], False)
        if n == "trupanion.com" and rtype == "MX":
            return ([{"type": "MX", "data": "10 mail.trupanion.com."}], False)
        if n == "trupanion.com" and rtype == "CAA":
            return ([{"type": "CAA", "data": '0 issue "letsencrypt.org"'}], False)
        if n == "trupanion.com" and rtype == "DNSKEY":
            return ([], True)
        return ([], False)

    monkeypatch.setattr(dns_doh, "query", fake_query)

    enr = make_enricher(DomainToEmailSecurity, {})
    # Clean apex domain should emit ZERO findings (passing checks are logged, not findings)
    apex_res = asyncio.run(enr.scan([Domain(domain="trupanion.com")]))
    apex_findings = enr.postprocess(apex_res, [Domain(domain="trupanion.com")])
    assert apex_findings == []

    # Subdomain without MX should emit ZERO findings (no subdomain SPF/DMARC/CAA/DNSSEC spam)
    sub_res = asyncio.run(enr.scan([Domain(domain="2ficrm.trupanion.com")]))
    sub_findings = enr.postprocess(sub_res, [Domain(domain="2ficrm.trupanion.com")])
    assert sub_findings == []


def test_subdomains_passive_caps_and_prioritizes_juicy_hosts(make_enricher, monkeypatch) -> None:
    noisy = [f"static{i}.example.com" for i in range(100)]
    juicy = ["vpn.example.com", "admin.example.com", "api.example.com"]

    async def fake_get_json(url, **kw):
        if "subdomain.center" in url:
            return noisy + juicy
        return []

    async def fake_get(url, **kw):
        class _R:
            text = ""

        return _R()

    monkeypatch.setattr(oh, "get_json", fake_get_json)
    monkeypatch.setattr(oh, "get", fake_get)

    enr = make_enricher(DomainToSubdomainsPassive, {"max_results": "10"})
    res = asyncio.run(enr.scan([Domain(domain="example.com")]))
    domains = [d.domain for d in enr.postprocess(res, [Domain(domain="example.com")])]

    assert len(domains) == 10
    assert set(juicy) <= set(domains)
