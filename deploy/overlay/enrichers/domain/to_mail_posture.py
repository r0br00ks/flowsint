"""Passive mail and service DNS posture: DKIM selectors, SRV records, MTA-STS, TLS-RPT, BIMI.

Uses DNS over HTTPS only. Emits Technology nodes for discovered mail/DKIM vendors and a Low Finding
when Active Directory / Exchange SRV records (_ldap, _kerberos, _autodiscover) are published publicly.
"""

import asyncio
import hashlib
from typing import Any, Dict, List, Tuple

from flowsint_enrichers import dns_doh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain
from flowsint_types.finding import Finding
from flowsint_types.technology import Technology

# (selector, vendor_or_none)
DKIM_SELECTORS: List[Tuple[str, str]] = [
    ("google", "Google Workspace"),
    ("selector1", "Microsoft 365"),
    ("selector2", "Microsoft 365"),
    ("k1", "Mailchimp"),
    ("k2", "Mailchimp"),
    ("mandrill", "Mandrill"),
    ("s1", "SendGrid"),
    ("s2", "SendGrid"),
    ("sendgrid", "SendGrid"),
    ("mailjet", "Mailjet"),
    ("zoho", "Zoho Mail"),
    ("protonmail", "Proton Mail"),
    ("sig1", "Amazon SES"),
    ("pic", "Proofpoint"),
    ("hs1", "HubSpot"),
    ("pm", "Postmark"),
    ("cm", "Campaign Monitor"),
    ("dkim", ""),
    ("mail", ""),
    ("smtp", ""),
]

SRV_PROBES: List[Tuple[str, str, bool]] = [
    ("_autodiscover._tcp", "Exchange Autodiscover", True),
    ("_ldap._tcp", "Active Directory LDAP", True),
    ("_kerberos._tcp", "Active Directory Kerberos", True),
    ("_sip._tls", "SIP / Skype / Teams", False),
    ("_sipfederationtls._tcp", "SIP Federation", False),
    ("_caldav._tcp", "CalDAV", False),
    ("_xmpp-client._tcp", "XMPP", False),
    ("_imaps._tcp", "IMAPS", False),
    ("_submission._tcp", "Mail Submission", False),
]


@flowsint_enricher
class DomainToMailPosture(FetchEnricher):
    """[DNS over HTTPS] Probes common DKIM selectors, SRV records (AD/Exchange/SIP), MTA-STS, TLS-RPT, and BIMI. Pure passive DNS."""

    InputType = Domain
    OutputType = Finding
    RELATIONSHIP = "HAS_FINDING"
    SOURCE = "DNS (mail/SRV posture)"

    @classmethod
    def name(cls) -> str:
        return "domain_to_mail_posture"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    def label_of(self, item) -> str:
        return item.domain

    async def fetch(self, item) -> Dict[str, Any]:
        d = item.domain.lower()
        sem = asyncio.Semaphore(12)

        async def _q(name: str, rtype: str) -> List[str]:
            async with sem:
                try:
                    recs, _ = await dns_doh.query(name, rtype)
                except Exception:
                    return []
                return [str(r.get("data") or "") for r in recs if r.get("type") == rtype]

        dkim_tasks = [_q(f"{sel}._domainkey.{d}", "TXT") for sel, _ in DKIM_SELECTORS]
        srv_tasks = [_q(f"{srv}.{d}", "SRV") for srv, _, _ in SRV_PROBES]
        posture_tasks = [
            _q(f"_mta-sts.{d}", "TXT"),
            _q(f"_smtp._tls.{d}", "TXT"),
            _q(f"default._bimi.{d}", "TXT"),
        ]
        all_res = await asyncio.gather(*(dkim_tasks + srv_tasks + posture_tasks))
        n_dkim = len(DKIM_SELECTORS)
        n_srv = len(SRV_PROBES)
        dkim_res = all_res[:n_dkim]
        srv_res = all_res[n_dkim : n_dkim + n_srv]
        mta_sts, tls_rpt, bimi = all_res[n_dkim + n_srv :]

        dkim_hits = []
        vendors = set()
        for (sel, vendor), recs in zip(DKIM_SELECTORS, dkim_res):
            if recs:
                dkim_hits.append(sel)
                if vendor:
                    vendors.add(vendor)

        srv_hits = []
        exposed_ad = []
        for (srv, label, is_ad), recs in zip(SRV_PROBES, srv_res):
            if recs:
                srv_hits.append(f"{srv} ({label})")
                if is_ad:
                    exposed_ad.append(f"{srv} ({label})")

        return {
            "dkim": dkim_hits,
            "vendors": sorted(vendors),
            "srv": srv_hits,
            "exposed_ad": exposed_ad,
            "mta_sts": bool(mta_sts),
            "tls_rpt": bool(tls_rpt),
            "bimi": bool(bimi),
        }

    def build(self, item, data: Dict[str, Any]) -> List[Finding]:
        d = item.domain.lower()
        out: List[Finding] = []
        if data.get("exposed_ad"):
            fid = "srv-ad-" + hashlib.sha256(d.encode()).hexdigest()[:16]
            out.append(
                Finding(
                    finding_id=fid,
                    title=f"Active Directory / Exchange SRV published in DNS ({', '.join(data['exposed_ad'])})",
                    severity="Low",
                    component=d,
                    source="DNS SRV",
                )
            )
        return out

    def postprocess(self, results: List[Dict[str, Any]], input_data: List[Domain] = None) -> List[Finding]:
        findings = super().postprocess(results, input_data)
        for row in results:
            item = row["item"]
            data = row["data"]
            for vendor in data.get("vendors") or []:
                tech = Technology(name=vendor, category="email", source="DNS DKIM")
                self.create_node(tech)
                self.create_relationship(item, tech, "USES_TECHNOLOGY")
            parts = []
            if data.get("dkim"):
                parts.append(f"DKIM selectors: {', '.join(data['dkim'])}")
            if data.get("mta_sts"):
                parts.append("MTA-STS")
            if data.get("tls_rpt"):
                parts.append("TLS-RPT")
            if data.get("bimi"):
                parts.append("BIMI")
            if data.get("srv"):
                parts.append(f"SRV: {', '.join(data['srv'])}")
            if parts:
                self.log_graph_message(f"{item.domain} mail/SRV posture: {'; '.join(parts)}")
        return findings


InputType = DomainToMailPosture.InputType
OutputType = DomainToMailPosture.OutputType
