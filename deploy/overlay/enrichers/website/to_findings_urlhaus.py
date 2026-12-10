from flowsint_enrichers.registry import flowsint_enricher
from flowsint_enrichers.urlhaus_base import API, UrlhausEnricher
from flowsint_types.website import Website


@flowsint_enricher
class WebsiteToFindingsUrlhaus(UrlhausEnricher):
    """[URLhaus] What abuse.ch knows about one exact URL: whether it still serves a payload, its tags, the malware family and the phishing flag from Spamhaus DBL. The URL must match URLhaus's record exactly, path and trailing slash included. Needs a free URLHAUS_AUTH_KEY in the vault."""

    InputType = Website
    ENDPOINT = f"{API}/url/"
    FIELD = "url"

    @classmethod
    def name(cls) -> str:
        return "website_to_findings_urlhaus"

    @classmethod
    def category(cls) -> str:
        return "Website"

    @classmethod
    def key(cls) -> str:
        return "url"

    def target_of(self, item) -> str:
        return str(item.url)


InputType = WebsiteToFindingsUrlhaus.InputType
OutputType = WebsiteToFindingsUrlhaus.OutputType
