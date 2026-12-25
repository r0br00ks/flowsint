"""Extract actionable entities (domains, CVEs, URLs, IPs, emails, wallets, technologies) from any Finding.

Turns findings such as "32 lookalike TLD domain(s) resolve for trupanion.com" or vulnerability/takeover
reports into live pivotable nodes on the graph so no Finding is ever a dead end.
"""

import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from flowsint_enrichers import page_extract as pe
from flowsint_enrichers.domain.to_entities_in_properties import DOMAIN_RE, FILE_EXT, IPV4_RE, URL_RE, _texts
from flowsint_enrichers.osint_base import ParamsEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.cve import Cve
from flowsint_types.domain import Domain
from flowsint_types.email import Email
from flowsint_types.finding import Finding
from flowsint_types.ip import Ip
from flowsint_types.technology import Technology
from flowsint_types.wallet import CryptoWallet
from flowsint_types.website import Website

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

# Reference/tracker hosts that appear in Finding.url metadata rather than being investigation targets.
REFERENCE_HOSTS = {
    "nvd.nist.gov",
    "api.first.org",
    "www.cisa.gov",
    "cisa.gov",
    "ddojo.techbrooks.ca",
    "urlhaus.abuse.ch",
    "cve.org",
    "www.cve.org",
    "cve.mitre.org",
    "owasp.org",
    "www.owasp.org",
    "cwe.mitre.org",
    "attack.mitre.org",
}


def _is_reference_host(host: str) -> bool:
    h = host.lower().strip(".")
    return h in REFERENCE_HOSTS or any(h.endswith("." + r) for r in REFERENCE_HOSTS)


def extract_finding_entities(finding: Finding) -> Dict[str, List[str]]:
    """Collect deduplicated actionable entities from all fields (including extras) of a Finding."""
    raw = finding.model_dump()
    found: Dict[str, List[str]] = {
        "cves": [],
        "domains": [],
        "urls": [],
        "ips": [],
        "emails": [],
        "wallets": [],
        "technologies": [],
    }
    seen: set = set()

    def add(kind: str, val: str) -> None:
        key = (kind, val.lower())
        if val and key not in seen:
            seen.add(key)
            found[kind].append(val)

    # Explicit structured fields first
    if finding.cve:
        for m in CVE_RE.findall(str(finding.cve)):
            add("cves", m.upper())
    if finding.component:
        comp = str(finding.component).strip()
        if comp:
            add("technologies", comp)

    # Scan all text fields (title, description, lookalikes, endpoint, remediation, url, etc.)
    # Skip `source` and `finding_id` so source names like "DefectDojo" or "urlhaus-123" don't pollute domains.
    filtered = {k: v for k, v in raw.items() if k not in {"finding_id", "source", "nodeLabel", "nodeType", "date", "status", "severity"}}
    text = "\n".join(_texts(filtered))

    for m in CVE_RE.findall(text):
        add("cves", m.upper())

    for e in sorted(pe.emails_in(text)):
        add("emails", e)

    for u in URL_RE.findall(text):
        clean_u = u.rstrip(".,;:!?)")
        host = (urlparse(clean_u).hostname or "").lower()
        if host and not _is_reference_host(host):
            add("urls", clean_u)
            if not IPV4_RE.fullmatch(host) and "." in host:
                add("domains", host)

    for a in pe.wallets_in(text):
        add("wallets", a)

    for m in IPV4_RE.findall(text):
        try:
            ip = ipaddress.ip_address(m)
        except ValueError:
            continue
        if ip.is_global:
            add("ips", str(ip))

    bare = re.sub(r"\S+@\S+", " ", URL_RE.sub(" ", text))
    for d in DOMAIN_RE.findall(bare):
        d = d.lower().strip(".")
        if d.rsplit(".", 1)[-1] in FILE_EXT or re.fullmatch(r"[\d.]+", d):
            continue
        if _is_reference_host(d):
            continue
        add("domains", d)

    for e in list(found["emails"]):
        dom = e.split("@", 1)[1].lower()
        if not _is_reference_host(dom):
            add("domains", dom)

    return found


@flowsint_enricher
class FindingToEntities(ParamsEnricher):
    """[Finding Pivot] Extracts every actionable domain, CVE, URL, IP, email, crypto wallet and technology mentioned in a Finding (including lookalike domain lists) and adds them as linked nodes to pivot deeper."""

    InputType = Finding
    OutputType = Any

    @classmethod
    def name(cls) -> str:
        return "finding_to_entities"

    @classmethod
    def category(cls) -> str:
        return "Finding"

    @classmethod
    def key(cls) -> str:
        return "finding_id"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return [
            {
                "name": "max_results",
                "type": "string",
                "description": "Add at most this many extracted entities per finding.",
                "required": False,
                "default": "50",
            }
        ]

    async def scan(self, data: List[Finding]) -> List[Dict[str, Any]]:
        return [{"item": f, "found": extract_finding_entities(f)} for f in data]

    def postprocess(self, results: List[Dict[str, Any]], input_data: Optional[List[Any]] = None) -> List[Any]:
        cap = int(float(self.params.get("max_results") or 50))
        out: List[Any] = []
        for r in results:
            finding: Finding = r["item"]
            found = r["found"]
            made: List[Tuple[Any, str]] = []
            for kind, ctor, rel in (
                ("cves", lambda v: Cve(cve_id=v, source="Finding"), "REFERENCES_CVE"),
                ("domains", lambda v: Domain(domain=v), "MENTIONS_DOMAIN"),
                ("urls", lambda v: Website(url=v), "REFERENCES_URL"),
                ("ips", lambda v: Ip(address=v), "MENTIONS_IP"),
                ("emails", lambda v: Email(email=v), "MENTIONS_EMAIL"),
                ("wallets", lambda v: CryptoWallet(address=v), "MENTIONS_WALLET"),
                (
                    "technologies",
                    lambda v: Technology(
                        name=v,
                        version=finding.component_version,
                        source="Finding",
                    ),
                    "AFFECTS_TECHNOLOGY",
                ),
            ):
                for v in found[kind]:
                    try:
                        made.append((ctor(v), rel))
                    except Exception:
                        continue
            self.create_node(finding)
            for obj, rel in made[:cap]:
                self.create_node(obj)
                self.create_relationship(finding, obj, rel)
                out.append(obj)
            shown = min(len(made), cap)
            skipped = max(0, len(made) - cap)
            label = finding.title or finding.finding_id
            self.log_graph_message(
                f"{label} -> {shown} pivotable entit{'y' if shown == 1 else 'ies'} extracted"
                + (f" ({skipped} more not added, raise max_results)" if skipped else ".")
            )
        return out


InputType = FindingToEntities.InputType
OutputType = FindingToEntities.OutputType
