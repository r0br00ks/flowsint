from typing import Any, Dict, List

from flowsint_enrichers.machine_base import SHARED_RULES, MachineEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain


@flowsint_enricher
class MachineDomainRecon(MachineEnricher):
    """[Machine] Full passive recon of a domain: DNS, email security, subdomains, takeover candidates, breaches, urlscan, reputation, WHOIS, archived URLs, code mentions, then the IPs, ASNs, organizations, websites, technologies, CVEs and usernames that follow from them. Active scanners are never run unless opted in."""

    InputType = Domain
    OutputType = Domain
    ROOT_STEPS = [
        "domain_to_dns_records_doh", "domain_to_ip", "domain_to_email_security",
        "domain_to_technologies_dns", "domain_to_mail_posture",
        "domain_to_subdomains_passive",
        "domain_to_takeover_candidates", "domain_to_breaches_xposedornot",
        "domain_to_urlscan_scans", "domain_to_urlscan_ips", "domain_to_urlscan_technologies",
        "domain_to_otx", "domain_to_blacklist_abusebox", "domain_to_whois_rdap", "domain_to_website",
        "domain_to_documents", "domain_to_devices_shodan", "domain_to_devices_zoomeye",
        "domain_to_wayback_urls", "domain_to_github_code", "domain_to_subdomains_common", "domain_to_tld_variants", "domain_to_emails_pgp",
    ]
    RULES = dict(SHARED_RULES, Domain=["domain_to_ip", "domain_to_takeover_candidates"])
    STEP_PARAMS = {
        "domain_to_wayback_urls": {"max_results": "25"},
        "domain_to_documents": {"max_results": "25"},
        "domain_to_github_code": {"max_results": "15"},
        "domain_to_devices_shodan": {"max_pages": "1"},
        "domain_to_devices_zoomeye": {"max_pages": "1"},
        "organization_to_domains_crtsh_org": {"max_results": "15"},
        "organization_to_documents": {"max_results": "15"},
        "organization_to_devices_shodan": {"max_pages": "1"},
        "technology_to_exploits_searchsploit": {"max_results": "5"},
        "cve_to_exploits_searchsploit": {"max_results": "5"},
    }

    @classmethod
    def name(cls) -> str:
        return "machine_domain_recon"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return super().get_params_schema() + [
            {
                "name": "include_spiderfoot",
                "type": "select",
                "description": "Also run the SpiderFoot passive scan (reuses a finished scan under a week old; a new one takes many minutes).",
                "required": False,
                "default": "no",
                "options": [{"label": "No", "value": "no"}, {"label": "Yes", "value": "yes"}],
            },
            {
                "name": "include_hudsonrock",
                "type": "select",
                "description": "Also query Hudson Rock Cavalier for aggregate infostealer exposure (sends the domain to Hudson Rock).",
                "required": False,
                "default": "no",
                "options": [{"label": "No", "value": "no"}, {"label": "Yes", "value": "yes"}],
            },
        ]

    def root_steps(self) -> List[str]:
        steps = list(self.ROOT_STEPS)
        if str(self.params.get("include_spiderfoot") or "no") == "yes":
            steps += ["domain_to_subdomains_spiderfoot", "domain_to_ips_spiderfoot", "domain_to_emails_spiderfoot"]
        if str(self.params.get("include_hudsonrock") or "no") == "yes":
            steps.append("domain_to_infostealer_hudsonrock")
        return steps

    def step_params(self) -> Dict[str, Dict[str, str]]:
        params = dict(self.STEP_PARAMS)
        if str(self.params.get("include_hudsonrock") or "no") == "yes":
            params["domain_to_infostealer_hudsonrock"] = {"authorized": "yes"}
        return params


InputType = MachineDomainRecon.InputType
OutputType = MachineDomainRecon.OutputType
