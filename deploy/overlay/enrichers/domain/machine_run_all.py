"""Maltego's "Run All Transforms": run every eligible enricher for a node's type, then for the type of each result.

The list is built from the enricher registry when the machine starts, so a newly added enricher is included without
editing anything. Left out on purpose: active scanners (they need `authorized=yes` and a human decision), other machines,
the n8n connector, slow third-party site searches (Maigret, Sherlock), SpiderFoot (starts a long scan), and paid-key sources
that would only log a failure.
"""

from typing import Any, Dict, List

from flowsint_enrichers.machine_base import MachineEnricher
from flowsint_enrichers.osint_base import ActiveEnricher
from flowsint_enrichers.registry import ENRICHER_REGISTRY, flowsint_enricher
from flowsint_types.asn import ASN
from flowsint_types.cve import Cve
from flowsint_types.domain import Domain
from flowsint_types.email import Email
from flowsint_types.finding import Finding
from flowsint_types.image import Image
from flowsint_types.individual import Individual
from flowsint_types.ip import Ip
from flowsint_types.organization import Organization
from flowsint_types.phone import Phone
from flowsint_types.username import Username
from flowsint_types.wallet import CryptoWallet
from flowsint_types.website import Website

SKIP_WORDS = (
    "_llm",
    "_gemini",
    "_reverse_search",
    "dummy",
    "spiderfoot",
    "dehashed",
    "whois_history",
    "domain_to_history",
    "socials_maigret",
    "socials_sherlock",
    "xalgorix",
    "subdomains_common",
    "_otx",
    "_shodan",
    "_github_",
    "_kali_nuclei",
    "_kali_dnstwist",
)
# ip_to_ports is a naabu port scan (active, though upstream does not mark it so); cidr_to_ips would fan a network range out
# into unrelated addresses; the crawler follows links across a whole site.
SKIP_NAMES = {"n8n_connector", "ip_to_ports", "cidr_to_ips", "website_to_crawler"}


def eligible_by_type() -> Dict[str, List[str]]:
    reg = getattr(ENRICHER_REGISTRY, "enrichers", None) or getattr(ENRICHER_REGISTRY, "_enrichers", None) or {}
    out: Dict[str, List[str]] = {}
    for name, cls in sorted(reg.items()):
        if name.startswith("machine_") or name in SKIP_NAMES or any(w in name for w in SKIP_WORDS):
            continue
        if isinstance(cls, type) and issubclass(cls, ActiveEnricher):
            continue
        t = getattr(getattr(cls, "InputType", None), "__name__", None)
        if t and t not in ("Any", "?"):
            out.setdefault(t, []).append(name)
    return out


class _RunAll(MachineEnricher):
    ROOT_TYPE = ""
    DEFAULT_DEPTH = "2"
    STEP_PARAMS = {
        "domain_to_wayback_urls": {"max_results": "25"},
        "domain_to_documents": {"max_results": "25"},
        "domain_to_devices_shodan": {"max_pages": "1"},
        "domain_to_devices_zoomeye": {"max_pages": "1"},
        "organization_to_domains_crtsh_org": {"max_results": "15"},
        "organization_to_documents": {"max_results": "15"},
        "organization_to_devices_shodan": {"max_pages": "1"},
        "technology_to_exploits_searchsploit": {"max_results": "5"},
        "cve_to_exploits_searchsploit": {"max_results": "5"},
    }

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        schema = [dict(p) for p in super().get_params_schema()]
        for p in schema:
            if p["name"] == "max_depth":
                p["default"] = cls.DEFAULT_DEPTH
                p["description"] = (
                    "How many levels to follow. 2 is discovery (find + initial context); "
                    "4 is deep pivot-to-pivot across discovered entities."
                )
        return schema

    def root_steps(self) -> List[str]:
        return eligible_by_type().get(self.ROOT_TYPE, [])

    def rules(self) -> Dict[str, List[str]]:
        return eligible_by_type()


@flowsint_enricher
class RunAllDomain(_RunAll):
    """[Machine] Run all: every eligible passive enricher on a domain, then deep pivot-to-pivot on what they find (IPs, websites, emails, wallets, technologies, CVEs ...). Automatically includes any newly added tool."""

    InputType = Domain
    OutputType = Domain
    ROOT_TYPE = "Domain"
    DEFAULT_DEPTH = "4"

    @classmethod
    def name(cls) -> str:
        return "machine_run_all_domain"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"


@flowsint_enricher
class RunAllIp(_RunAll):
    """[Machine] Run all: every eligible passive enricher on an IP address, then deep pivot-to-pivot on what they find."""

    InputType = Ip
    OutputType = Ip
    ROOT_TYPE = "Ip"
    DEFAULT_DEPTH = "4"

    @classmethod
    def name(cls) -> str:
        return "machine_run_all_ip"

    @classmethod
    def category(cls) -> str:
        return "Ip"

    @classmethod
    def key(cls) -> str:
        return "address"


@flowsint_enricher
class RunAllEmail(_RunAll):
    """[Machine] Run all: every eligible passive enricher on an email address (domain, Gravatar, GitHub, username, breach and infostealer exposure), then deep pivot-to-pivot on what they find."""

    InputType = Email
    OutputType = Email
    ROOT_TYPE = "Email"
    DEFAULT_DEPTH = "4"

    @classmethod
    def name(cls) -> str:
        return "machine_run_all_email"

    @classmethod
    def category(cls) -> str:
        return "Email"

    @classmethod
    def key(cls) -> str:
        return "email"


@flowsint_enricher
class RunAllWebsite(_RunAll):
    """[Machine] Run all: every eligible passive enricher on a website (headers, technologies, TLS, links, wallets, emails, phones), then deep pivot-to-pivot on what they find."""

    InputType = Website
    OutputType = Website
    ROOT_TYPE = "Website"
    DEFAULT_DEPTH = "4"

    @classmethod
    def name(cls) -> str:
        return "machine_run_all_website"

    @classmethod
    def category(cls) -> str:
        return "Website"

    @classmethod
    def key(cls) -> str:
        return "url"


@flowsint_enricher
class RunAllUsername(_RunAll):
    """[Machine] Run all: every eligible passive enricher on a username, then deep pivot-to-pivot on what they find."""

    InputType = Username
    OutputType = Username
    ROOT_TYPE = "Username"
    DEFAULT_DEPTH = "4"

    @classmethod
    def name(cls) -> str:
        return "machine_run_all_username"

    @classmethod
    def category(cls) -> str:
        return "Username"

    @classmethod
    def key(cls) -> str:
        return "value"


@flowsint_enricher
class RunAllOrganization(_RunAll):
    """[Machine] Discovery (2 layers): runs every eligible passive Organization enricher (brand domains, crt.sh certs, GLEIF, ASN/info) plus 1 layer on discovered entities, then stops for you to pick targets to pivot deeper."""

    InputType = Organization
    OutputType = Organization
    ROOT_TYPE = "Organization"
    DEFAULT_DEPTH = "2"

    @classmethod
    def name(cls) -> str:
        return "machine_run_all_organization"

    @classmethod
    def category(cls) -> str:
        return "Organization"

    @classmethod
    def key(cls) -> str:
        return "name"


@flowsint_enricher
class RunAllIndividual(_RunAll):
    """[Machine] Discovery (2 layers): runs every eligible passive Individual enricher (domains, PGP emails, organizations) plus 1 layer on discovered entities, then stops for you to pivot deeper."""

    InputType = Individual
    OutputType = Individual
    ROOT_TYPE = "Individual"
    DEFAULT_DEPTH = "2"

    @classmethod
    def name(cls) -> str:
        return "machine_run_all_individual"

    @classmethod
    def category(cls) -> str:
        return "Individual"

    @classmethod
    def key(cls) -> str:
        return "full_name"


@flowsint_enricher
class RunAllCryptoWallet(_RunAll):
    """[Machine] Run all: every eligible passive CryptoWallet enricher (Bitcoin/ETH transactions, NFTs, counterparties), pivoting deeply on discovered addresses and entities."""

    InputType = CryptoWallet
    OutputType = CryptoWallet
    ROOT_TYPE = "CryptoWallet"
    DEFAULT_DEPTH = "4"

    @classmethod
    def name(cls) -> str:
        return "machine_run_all_cryptowallet"

    @classmethod
    def category(cls) -> str:
        return "CryptoWallet"

    @classmethod
    def key(cls) -> str:
        return "address"


@flowsint_enricher
class RunAllCve(_RunAll):
    """[Machine] Run all: every eligible passive CVE enricher (EPSS, CISA KEV, DefectDojo), pivoting on discovered entities."""

    InputType = Cve
    OutputType = Cve
    ROOT_TYPE = "Cve"
    DEFAULT_DEPTH = "4"

    @classmethod
    def name(cls) -> str:
        return "machine_run_all_cve"

    @classmethod
    def category(cls) -> str:
        return "Cve"

    @classmethod
    def key(cls) -> str:
        return "cve_id"


@flowsint_enricher
class RunAllAsn(_RunAll):
    """[Machine] Run all: every eligible passive ASN enricher (RIPEstat prefixes, PeeringDB peers, CIDRs), pivoting on discovered entities."""

    InputType = ASN
    OutputType = ASN
    ROOT_TYPE = "ASN"
    DEFAULT_DEPTH = "4"

    @classmethod
    def name(cls) -> str:
        return "machine_run_all_asn"

    @classmethod
    def category(cls) -> str:
        return "ASN"

    @classmethod
    def key(cls) -> str:
        return "number"


@flowsint_enricher
class RunAllPhone(_RunAll):
    """[Machine] Run all: every eligible passive Phone enricher (carrier, Hudson Rock infostealer), pivoting on discovered entities."""

    InputType = Phone
    OutputType = Phone
    ROOT_TYPE = "Phone"
    DEFAULT_DEPTH = "4"

    @classmethod
    def name(cls) -> str:
        return "machine_run_all_phone"

    @classmethod
    def category(cls) -> str:
        return "Phone"

    @classmethod
    def key(cls) -> str:
        return "number"


@flowsint_enricher
class RunAllFinding(_RunAll):
    """[Machine] Discovery (2 layers): extracts all entities/CVEs from a Finding and runs 1 layer of eligible passive enrichers on them."""

    InputType = Finding
    OutputType = Finding
    ROOT_TYPE = "Finding"
    DEFAULT_DEPTH = "2"

    @classmethod
    def name(cls) -> str:
        return "machine_run_all_finding"

    @classmethod
    def category(cls) -> str:
        return "Finding"

    @classmethod
    def key(cls) -> str:
        return "finding_id"


@flowsint_enricher
class RunAllImage(_RunAll):
    """[Machine] Free Visual OSINT (2 layers): extracts EXIF/GPS metadata from an Image and pivots on any discovered Locations or entities (Free only; Gemini Vision stays opt-in)."""

    InputType = Image
    OutputType = Image
    ROOT_TYPE = "Image"
    DEFAULT_DEPTH = "2"

    @classmethod
    def name(cls) -> str:
        return "machine_run_all_image"

    @classmethod
    def category(cls) -> str:
        return "Image"

    @classmethod
    def key(cls) -> str:
        return "url"


InputType = RunAllDomain.InputType
OutputType = RunAllDomain.OutputType
