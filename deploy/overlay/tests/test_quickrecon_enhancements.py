"""Offline tests for machine_base speed/sub_score, DNS tech, mail posture, RDAP & TLD findings."""

import asyncio
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

from flowsint_enrichers import dns_doh
from flowsint_enrichers import machine_base as mb
from flowsint_enrichers.domain.machine_domain_recon import MachineDomainRecon
from flowsint_enrichers.domain.to_discovery import DomainToTldVariants
from flowsint_enrichers.domain.to_mail_posture import DomainToMailPosture
from flowsint_enrichers.domain.to_technologies_dns import DomainToTechnologiesDns, detect_from_records
from flowsint_enrichers.domain.to_whois_rdap import DomainToWhoisRdap
from flowsint_types.domain import Domain
from flowsint_types.finding import Finding
from flowsint_types.technology import Technology


def test_sub_score_prioritizes_juicy_subdomains_over_noisy() -> None:
    assert mb.sub_score("vpn.acme.org") > mb.sub_score("blog.acme.org") > mb.sub_score("www.acme.org")
    assert mb.sub_score("admin-portal.acme.org") > mb.sub_score("cdn1.acme.org")


def test_machine_keeps_juicy_subdomains_under_cap(monkeypatch) -> None:
    executed = []

    class FakeSub:
        def __init__(self, fn, out_type):
            self._fn = fn
            self.OutputType = out_type

        async def execute(self, data):
            executed.append(data[0])
            return self._fn(data[0])

    class FakeReg:
        def get_enricher(self, name, *a, **kw):
            if name == "root":
                return FakeSub(
                    lambda _i: [
                        Domain(domain="www.acme.org"),
                        Domain(domain="cdn.acme.org"),
                        Domain(domain="vpn.acme.org"),
                        Domain(domain="admin.acme.org"),
                    ],
                    Domain,
                )
            return FakeSub(lambda _i: [], Domain)

    monkeypatch.setattr(mb, "ENRICHER_REGISTRY", FakeReg())

    class M(mb.MachineEnricher):
        ROOT_STEPS = ["root"]
        RULES = {"Domain": ["follow"]}

        @classmethod
        def name(cls):
            return "m"

        @classmethod
        def category(cls):
            return "Domain"

        @classmethod
        def key(cls):
            return "domain"

    m = M(sketch_id="s", scan_id="c", graph_service=MagicMock(), params={"max_depth": "2", "max_per_type": "2", "skip_cdn_ips": "no"})
    asyncio.run(m.run_machine(Domain(domain="acme.org")))
    followed = [d["domain"] for d in executed[1:]]
    assert set(followed) == {"vpn.acme.org", "admin.acme.org"}


def test_machine_step_timeout_does_not_stall_other_steps(monkeypatch) -> None:
    class SlowSub:
        OutputType = Domain

        async def execute(self, data):
            await asyncio.sleep(5)
            return []

    class FastSub:
        OutputType = Domain

        async def execute(self, data):
            return [Domain(domain="api.acme.org")]

    class FakeReg:
        def get_enricher(self, name, *a, **kw):
            return SlowSub() if name == "slow" else FastSub()

    monkeypatch.setattr(mb, "ENRICHER_REGISTRY", FakeReg())

    class M(mb.MachineEnricher):
        ROOT_STEPS = ["slow", "fast"]
        RULES = {}
        STEP_TIMEOUT = 0.05

        @classmethod
        def name(cls):
            return "m_timeout"

        @classmethod
        def category(cls):
            return "Domain"

        @classmethod
        def key(cls):
            return "domain"

    m = M(sketch_id="s", scan_id="c", graph_service=MagicMock(), params={"max_depth": "1", "skip_cdn_ips": "no"})
    stats = asyncio.run(m.run_machine(Domain(domain="acme.org")))
    assert stats["steps"] == 2
    assert stats["entities"] == 1


def test_dns_tech_detection_maps_mx_txt_ns_cname(make_enricher, monkeypatch) -> None:
    hits = detect_from_records(
        mx=["10 alt1.aspmx.l.google.com.", "20 mxa.mailgun.org."],
        txt=["v=spf1 include:servers.mcsv.net ~all", "atlassian-domain-verification=abc"],
        ns=["ns1.cloudflare.com.", "ns-123.awsdns-10.com."],
        cname=["app.azurewebsites.net."],
    )
    names = {name for name, _ in hits}
    assert {"Google Workspace", "Mailgun", "Mailchimp", "Atlassian", "Cloudflare", "Amazon Route 53", "Microsoft Azure"} <= names

    async def fake_query(name, rtype, dnssec=False):
        if rtype == "TXT":
            return ([{"type": "TXT", "data": "atlassian-domain-verification=xyz"}], False)
        return ([], False)

    monkeypatch.setattr(dns_doh, "query", fake_query)
    enr = make_enricher(DomainToTechnologiesDns, {})
    res = asyncio.run(enr.scan([Domain(domain="acme.org")]))
    techs = enr.postprocess(res, [Domain(domain="acme.org")])
    assert [t.name for t in techs] == ["Atlassian"]
    assert "domain_to_technologies_dns" in MachineDomainRecon.ROOT_STEPS


def test_mail_posture_emits_dkim_tech_and_ad_srv_finding(make_enricher, monkeypatch) -> None:
    async def fake_query(name, rtype, dnssec=False):
        n = name.lower()
        if n == "selector1._domainkey.acme.org" and rtype == "TXT":
            return ([{"type": "TXT", "data": "v=DKIM1; k=rsa; p=AAA"}], False)
        if n == "_autodiscover._tcp.acme.org" and rtype == "SRV":
            return ([{"type": "SRV", "data": "0 0 443 autodiscover.acme.org"}], False)
        return ([], False)

    monkeypatch.setattr(dns_doh, "query", fake_query)
    enr = make_enricher(DomainToMailPosture, {})
    res = asyncio.run(enr.scan([Domain(domain="acme.org")]))
    findings = enr.postprocess(res, [Domain(domain="acme.org")])
    assert len(findings) == 1
    assert findings[0].severity == "Low"
    assert "autodiscover" in findings[0].title.lower()
    created_types = {type(n) for n in enr.graph_service.nodes}
    assert Technology in created_types
    assert "domain_to_mail_posture" in MachineDomainRecon.ROOT_STEPS


def test_rdap_emits_transfer_lock_and_expiry_findings(make_enricher, monkeypatch) -> None:
    soon = (datetime.now(timezone.utc) + timedelta(days=10)).isoformat()

    async def fake_get_json(url, **kw):
        return {
            "handle": "DOM-1",
            "status": ["active"],
            "events": [{"eventAction": "expiration", "eventDate": soon}],
            "entities": [],
            "nameservers": [],
        }

    from flowsint_enrichers import osint_http as oh

    monkeypatch.setattr(oh, "get_json", fake_get_json)
    enr = make_enricher(DomainToWhoisRdap, {})
    res = asyncio.run(enr.scan([Domain(domain="acme.org")]))
    enr.postprocess(res, [Domain(domain="acme.org")])
    findings = [n for n in enr.graph_service.nodes if isinstance(n, Finding)]
    ids = {f.finding_id for f in findings}
    assert "rdap-nolock-acme.org" in ids
    assert "rdap-expiry-acme.org" in ids


def test_tld_variants_emits_lookalike_finding(make_enricher, monkeypatch) -> None:
    async def fake_query(name, rtype, dnssec=False):
        if name in {"acme.net", "acme.io", "acme.co", "acme.xyz", "acme.app"}:
            return ([{"type": "NS", "data": "ns1.example.net"}], False)
        return ([], False)

    monkeypatch.setattr(dns_doh, "query", fake_query)
    enr = make_enricher(DomainToTldVariants, {})
    res = asyncio.run(enr.scan([Domain(domain="acme.org")]))
    enr.postprocess(res, [Domain(domain="acme.org")])
    findings = [n for n in enr.graph_service.nodes if isinstance(n, Finding)]
    assert len(findings) == 1
    assert findings[0].severity == "Medium"
    assert "5 lookalike" in findings[0].title
