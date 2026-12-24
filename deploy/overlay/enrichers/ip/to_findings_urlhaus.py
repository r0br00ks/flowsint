from flowsint_enrichers.registry import flowsint_enricher
from flowsint_enrichers.urlhaus_base import UrlhausEnricher
from flowsint_types.ip import Ip


@flowsint_enricher
class IpToFindingsUrlhaus(UrlhausEnricher):
    """[URLhaus] Malware URLs abuse.ch has seen served from an IP address. Spamhaus DBL has no opinion on bare IPs, so these findings are malware only. Needs a free URLHAUS_AUTH_KEY in the vault."""

    InputType = Ip

    @classmethod
    def name(cls) -> str:
        return "ip_to_findings_urlhaus"

    @classmethod
    def category(cls) -> str:
        return "Ip"

    @classmethod
    def key(cls) -> str:
        return "address"

    def target_of(self, item) -> str:
        return item.address


InputType = IpToFindingsUrlhaus.InputType
OutputType = IpToFindingsUrlhaus.OutputType
