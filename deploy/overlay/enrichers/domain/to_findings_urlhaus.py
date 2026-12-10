from flowsint_enrichers.registry import flowsint_enricher
from flowsint_enrichers.urlhaus_base import UrlhausEnricher
from flowsint_types.domain import Domain


@flowsint_enricher
class DomainToFindingsUrlhaus(UrlhausEnricher):
    """[URLhaus] Malware URLs abuse.ch has seen on a domain, and phishing hosting when Spamhaus DBL says so. Needs a free URLHAUS_AUTH_KEY in the vault."""

    InputType = Domain

    @classmethod
    def name(cls) -> str:
        return "domain_to_findings_urlhaus"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    def target_of(self, item) -> str:
        return item.domain.lower()


InputType = DomainToFindingsUrlhaus.InputType
OutputType = DomainToFindingsUrlhaus.OutputType
