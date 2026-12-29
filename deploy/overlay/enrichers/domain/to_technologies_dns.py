"""Passive DNS-based technology & SaaS vendor detection (MX, TXT/SPF, NS, CNAME).

Pure DNS over HTTPS — never touches the target directly, completes in under a second, and maps
the target's cloud, CDN, mail, and SaaS footprint as Technology nodes.
"""

import asyncio
import re
from typing import Any, Dict, List, Tuple

from flowsint_enrichers import dns_doh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_enrichers.tech_normalize import dedupe_technologies
from flowsint_types.domain import Domain
from flowsint_types.technology import Technology

# (regex, technology_name, category)
MX_RULES: List[Tuple[re.Pattern, str, str]] = [
    (re.compile(r"(?:aspmx|googlemail|smtp\.google)\b", re.I), "Google Workspace", "email"),
    (re.compile(r"\.mail\.protection\.outlook\.com", re.I), "Microsoft 365", "email"),
    (re.compile(r"\.pphosted\.com", re.I), "Proofpoint", "email-security"),
    (re.compile(r"\.mimecast\.com", re.I), "Mimecast", "email-security"),
    (re.compile(r"\.barracudanetworks\.com", re.I), "Barracuda", "email-security"),
    (re.compile(r"\.zoho\.(?:com|eu)", re.I), "Zoho Mail", "email"),
    (re.compile(r"\.messagingengine\.com", re.I), "Fastmail", "email"),
    (re.compile(r"\.mailgun\.org", re.I), "Mailgun", "email"),
    (re.compile(r"\.sendgrid\.net", re.I), "SendGrid", "email"),
    (re.compile(r"\.protonmail\.ch", re.I), "Proton Mail", "email"),
    (re.compile(r"\.amazonses\.com", re.I), "Amazon SES", "email"),
    (re.compile(r"\.iphmx\.com", re.I), "Cisco Secure Email", "email-security"),
    (re.compile(r"\.secureserver\.net", re.I), "GoDaddy Mail", "email"),
    (re.compile(r"\.emailsrvr\.com", re.I), "Rackspace Email", "email"),
    (re.compile(r"\.messagelabs\.com", re.I), "Broadcom Email Security", "email-security"),
]

TXT_RULES: List[Tuple[re.Pattern, str, str]] = [
    (re.compile(r"google-site-verification=", re.I), "Google Search Console", "analytics"),
    (re.compile(r"include:_spf\.google\.com", re.I), "Google Workspace", "email"),
    (re.compile(r"MS=ms\d+|include:spf\.protection\.outlook\.com", re.I), "Microsoft 365", "saas"),
    (re.compile(r"amazonses\.com|amazonses:", re.I), "Amazon SES", "email"),
    (re.compile(r"include:sendgrid\.net", re.I), "SendGrid", "email"),
    (re.compile(r"include:servers\.mcsv\.net", re.I), "Mailchimp", "marketing"),
    (re.compile(r"include:mailgun\.org", re.I), "Mailgun", "email"),
    (re.compile(r"include:mktomail\.com|marketo", re.I), "Marketo", "marketing"),
    (re.compile(r"include:_spf\.salesforce\.com|salesforce", re.I), "Salesforce", "crm"),
    (re.compile(r"include:mail\.zendesk\.com|zendesk", re.I), "Zendesk", "support"),
    (re.compile(r"include:hubspotemail\.net|hubspot", re.I), "HubSpot", "marketing"),
    (re.compile(r"atlassian-domain-verification=", re.I), "Atlassian", "saas"),
    (re.compile(r"docusign=", re.I), "DocuSign", "saas"),
    (re.compile(r"adobe-idp-site-verification=|adobe-sign-verification=", re.I), "Adobe", "saas"),
    (re.compile(r"ZOOM_verify_", re.I), "Zoom", "saas"),
    (re.compile(r"slack-domain-verification=", re.I), "Slack", "saas"),
    (re.compile(r"dropbox-domain-verification=", re.I), "Dropbox", "saas"),
    (re.compile(r"facebook-domain-verification=", re.I), "Meta", "marketing"),
    (re.compile(r"apple-domain-verification=", re.I), "Apple Business", "saas"),
    (re.compile(r"stripe-verification=", re.I), "Stripe", "payments"),
    (re.compile(r"status-page-domain-verification=", re.I), "Statuspage", "status"),
    (re.compile(r"onetrust-domain-verification=", re.I), "OneTrust", "privacy"),
    (re.compile(r"knowbe4-site-verification=", re.I), "KnowBe4", "security"),
    (re.compile(r"okta-verification=", re.I), "Okta", "identity"),
    (re.compile(r"duo_sso_verification=", re.I), "Cisco Duo", "identity"),
    (re.compile(r"mongodb-site-verification=", re.I), "MongoDB Atlas", "database"),
    (re.compile(r"cisco-ci-domain-verification=", re.I), "Cisco Webex", "saas"),
    (re.compile(r"twilio-domain-verification=", re.I), "Twilio", "communications"),
    (re.compile(r"spf\.mtasv\.net", re.I), "Postmark", "email"),
    (re.compile(r"sparkpostmail\.com", re.I), "SparkPost", "email"),
    (re.compile(r"spf\.sendinblue\.com|brevo-code:", re.I), "Brevo", "marketing"),
    (re.compile(r"include:spf\.mandrillapp\.com", re.I), "Mandrill", "email"),
    (re.compile(r"include:spf\.pphosted\.com", re.I), "Proofpoint", "email-security"),
    (re.compile(r"include:_netblocks\.mimecast\.com", re.I), "Mimecast", "email-security"),
    (re.compile(r"hubspot-developer-verification=|intercom", re.I), "Intercom", "support"),
    (re.compile(r"cloudflare-verify=", re.I), "Cloudflare", "cdn"),
]

HOST_RULES: List[Tuple[re.Pattern, str, str]] = [
    (re.compile(r"\.cloudflare\.com$|\.cdn\.cloudflare\.net$", re.I), "Cloudflare", "cdn"),
    (re.compile(r"\.awsdns-\d+\.", re.I), "Amazon Route 53", "dns"),
    (re.compile(r"\.cloudfront\.net$", re.I), "Amazon CloudFront", "cdn"),
    (re.compile(r"\.elb\.amazonaws\.com$", re.I), "AWS ELB", "cloud"),
    (re.compile(r"\.azure-dns\.|\.azureedge\.net$|\.azurefd\.net$|\.azurewebsites\.net$|\.trafficmanager\.net$", re.I), "Microsoft Azure", "cloud"),
    (re.compile(r"\.googledomains\.com$|\.googlehosted\.com$|\.appspot\.com$", re.I), "Google Cloud", "cloud"),
    (re.compile(r"\.fastly\.net$|\.fastlylb\.net$", re.I), "Fastly", "cdn"),
    (re.compile(r"\.akamaiedge\.net$|\.akadns\.net$|\.akam\.net$|\.edgekey\.net$", re.I), "Akamai", "cdn"),
    (re.compile(r"\.impervadns\.net$|\.incapdns\.net$", re.I), "Imperva", "waf"),
    (re.compile(r"\.nsone\.net$", re.I), "NS1", "dns"),
    (re.compile(r"\.ultradns\.", re.I), "UltraDNS", "dns"),
    (re.compile(r"\.vercel-dns\.com$", re.I), "Vercel", "hosting"),
    (re.compile(r"\.netlify\.com$|\.netlify\.app$", re.I), "Netlify", "hosting"),
    (re.compile(r"\.myshopify\.com$|shops\.myshopify\.com$", re.I), "Shopify", "ecommerce"),
    (re.compile(r"\.github\.io$", re.I), "GitHub Pages", "hosting"),
]


def detect_from_records(mx: List[str], txt: List[str], ns: List[str], cname: List[str]) -> List[Tuple[str, str]]:
    """Return deduplicated (name, category) tuples matched across DNS records."""
    found: Dict[str, str] = {}
    for val in mx:
        for rx, name, cat in MX_RULES:
            if rx.search(val):
                found.setdefault(name, cat)
    for val in txt:
        for rx, name, cat in TXT_RULES:
            if rx.search(val):
                found.setdefault(name, cat)
    for val in ns + cname:
        clean = val.strip().rstrip(".")
        for rx, name, cat in HOST_RULES:
            if rx.search(clean):
                found.setdefault(name, cat)
    return sorted(found.items())


@flowsint_enricher
class DomainToTechnologiesDns(FetchEnricher):
    """[DNS over HTTPS] Passive SaaS, cloud, CDN, and mail vendor detection from MX, TXT/SPF, NS, and CNAME records. Sends nothing to the target."""

    InputType = Domain
    OutputType = Technology
    RELATIONSHIP = "USES_TECHNOLOGY"
    SOURCE = "DNS"

    @classmethod
    def name(cls) -> str:
        return "domain_to_technologies_dns"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    def label_of(self, item) -> str:
        return item.domain

    async def fetch(self, item) -> Dict[str, List[str]]:
        domain = item.domain.lower()

        async def _q(rtype: str) -> List[str]:
            try:
                recs, _ = await dns_doh.query(domain, rtype)
            except Exception:
                return []
            return [str(r.get("data") or "") for r in recs if r.get("type") == rtype]

        mx, txt, ns, cname = await asyncio.gather(_q("MX"), _q("TXT"), _q("NS"), _q("CNAME"))
        return {"mx": mx, "txt": txt, "ns": ns, "cname": cname}

    def build(self, item, data: Dict[str, List[str]]) -> List[Technology]:
        hits = detect_from_records(
            data.get("mx") or [],
            data.get("txt") or [],
            data.get("ns") or [],
            data.get("cname") or [],
        )
        return dedupe_technologies([Technology(name=name, category=cat, source="DNS") for name, cat in hits])


InputType = DomainToTechnologiesDns.InputType
OutputType = DomainToTechnologiesDns.OutputType
