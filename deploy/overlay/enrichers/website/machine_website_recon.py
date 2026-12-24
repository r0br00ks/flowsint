from typing import Any, Dict, List

from flowsint_enrichers.domain.machine_domain_recon import MachineDomainRecon
from flowsint_enrichers.machine_base import SHARED_RULES, WEBSITE_STEPS, MachineEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.website import Website


@flowsint_enricher
class MachineWebsiteRecon(MachineEnricher):
    """[Machine] Full passive recon starting from a Website: security headers, TLS, technologies, emails, phones, wallets, plus extracts the domain and runs full domain recon (DNS, subdomains, takeover checks, breaches, urlscan, IPs, ASNs, organizations, CVEs)."""

    InputType = Website
    OutputType = Website
    ROOT_STEPS = ["website_to_domain"] + list(WEBSITE_STEPS)
    RULES = dict(SHARED_RULES, Domain=["domain_to_ip", "domain_to_takeover_candidates"])
    STEP_PARAMS = dict(MachineDomainRecon.STEP_PARAMS)

    @classmethod
    def name(cls) -> str:
        return "machine_website_recon"

    @classmethod
    def category(cls) -> str:
        return "Website"

    @classmethod
    def key(cls) -> str:
        return "url"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return super().get_params_schema() + [
            {
                "name": "include_spiderfoot",
                "type": "select",
                "description": "Also run the SpiderFoot passive scan on the extracted domain (reuses a finished scan under a week old; a new one takes many minutes).",
                "required": False,
                "default": "no",
                "options": [{"label": "No", "value": "no"}, {"label": "Yes", "value": "yes"}],
            },
            {
                "name": "include_hudsonrock",
                "type": "select",
                "description": "Also query Hudson Rock Cavalier on the extracted domain for aggregate infostealer exposure.",
                "required": False,
                "default": "no",
                "options": [{"label": "No", "value": "no"}, {"label": "Yes", "value": "yes"}],
            },
        ]

    def rules_for(self, depth: int, type_name: str) -> List[str]:
        if depth == 0 and type_name == "Domain":
            steps = list(MachineDomainRecon.ROOT_STEPS)
            if str(self.params.get("include_spiderfoot") or "no") == "yes":
                steps += ["domain_to_subdomains_spiderfoot", "domain_to_ips_spiderfoot", "domain_to_emails_spiderfoot"]
            if str(self.params.get("include_hudsonrock") or "no") == "yes":
                steps.append("domain_to_infostealer_hudsonrock")
            return steps
        return super().rules_for(depth, type_name)

    def step_params(self) -> Dict[str, Dict[str, str]]:
        params = dict(self.STEP_PARAMS)
        if str(self.params.get("include_hudsonrock") or "no") == "yes":
            params["domain_to_infostealer_hudsonrock"] = {"authorized": "yes"}
        return params


InputType = MachineWebsiteRecon.InputType
OutputType = MachineWebsiteRecon.OutputType
