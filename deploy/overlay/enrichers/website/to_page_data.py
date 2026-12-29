from typing import Any, Dict, List

from flowsint_enrichers import page_extract as pe
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.address import Location
from flowsint_types.email import Email
from flowsint_types.individual import Individual
from flowsint_types.organization import Organization
from flowsint_types.phone import Phone
from flowsint_types.social_account import SocialAccount
from flowsint_types.username import Username
from flowsint_types.wallet import CryptoWallet
from flowsint_types.website import Website


DEEP_PARAM = [
    {
        "name": "deep",
        "type": "select",
        "description": "Also read ordinary contact, about, find-us, team, privacy, imprint, donate and support pages on the same site (up to 10 extra GET requests).",
        "required": False,
        "default": "yes",
        "options": [{"label": "Yes", "value": "yes"}, {"label": "No", "value": "no"}],
    }
]


class _PageEnricher(FetchEnricher):
    """Shared fetch for the 'found on this web page' enrichers."""

    InputType = Website
    SOURCE = "web page"

    @classmethod
    def category(cls) -> str:
        return "Website"

    @classmethod
    def key(cls) -> str:
        return "url"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return list(DEEP_PARAM)

    def label_of(self, item) -> str:
        return str(item.url)

    async def fetch(self, item) -> Dict[str, str]:
        return await pe.fetch_pages(str(item.url), deep=str(self.params.get("deep") or "yes") == "yes")


@flowsint_enricher
class WebsiteToWallets(_PageEnricher):
    """[Web page] Crypto wallet addresses (Bitcoin, Ethereum, Litecoin, Dogecoin) published on a site, found by reading the page and its contact, donate and support pages. Bitcoin-family addresses are checksum-validated."""

    OutputType = CryptoWallet
    RELATIONSHIP = "MENTIONS_WALLET"

    @classmethod
    def name(cls) -> str:
        return "website_to_wallets"

    def build(self, item, data: Dict[str, str]) -> List[CryptoWallet]:
        found: Dict[str, str] = {}
        for page, html in data.items():
            for addr, chain in pe.wallets_in(html).items():
                found.setdefault(addr, f"{chain} on {page}")
        return [CryptoWallet(address=a) for a in sorted(found)]


@flowsint_enricher
class WebsiteToEmails(_PageEnricher):
    """[Web page] Email addresses published on a site (mailto:, plain text, JSON-LD, and Cloudflare email obfuscation)."""

    OutputType = Email
    RELATIONSHIP = "HAS_EMAIL"

    @classmethod
    def name(cls) -> str:
        return "website_to_emails"

    def build(self, item, data: Dict[str, str]) -> List[Email]:
        found = set()
        for html in data.values():
            found |= pe.emails_in(html)
        out = []
        for e in sorted(found):
            try:
                out.append(Email(email=e))
            except Exception:
                continue
        return out


@flowsint_enricher
class WebsiteToPhones(_PageEnricher):
    """[Web page] Phone numbers published on a site (tel: links, JSON-LD ContactPoint/telephone, and international numbers)."""

    OutputType = Phone
    RELATIONSHIP = "HAS_PHONE"

    @classmethod
    def name(cls) -> str:
        return "website_to_phones"

    def build(self, item, data: Dict[str, str]) -> List[Phone]:
        found = set()
        for html in data.values():
            found |= pe.phones_in(html)
        out = []
        for p in sorted(found):
            try:
                out.append(Phone(number=p))
            except Exception:
                continue
        return out


@flowsint_enricher
class WebsiteToAddresses(_PageEnricher):
    """[Web page] Physical addresses from JSON-LD PostalAddress and <address> elements on the site and its contact/about/imprint pages."""

    OutputType = Location
    RELATIONSHIP = "HAS_ADDRESS"

    @classmethod
    def name(cls) -> str:
        return "website_to_addresses"

    def build(self, item, data: Dict[str, str]) -> List[Location]:
        seen = set()
        out: List[Location] = []
        for html in data.values():
            for addr in pe.addresses_in(html):
                street = (addr.get("address") or "").strip()
                if not street or street.lower() in seen:
                    continue
                seen.add(street.lower())
                try:
                    out.append(
                        Location(
                            address=street,
                            city=addr.get("city") or "",
                            country=addr.get("country") or "",
                            zip=addr.get("zip") or "",
                        )
                    )
                except Exception:
                    continue
        return out


@flowsint_enricher
class WebsiteToOrganizations(_PageEnricher):
    """[Web page] Organizations / LocalBusiness entities extracted from JSON-LD structured data."""

    OutputType = Organization
    RELATIONSHIP = "OPERATED_BY"

    @classmethod
    def name(cls) -> str:
        return "website_to_organizations"

    def build(self, item, data: Dict[str, str]) -> List[Organization]:
        seen = set()
        out: List[Organization] = []
        for html in data.values():
            jld = pe.extract_jsonld(html)
            for org in jld.get("organizations") or []:
                name = (org.get("name") or "").strip()
                if not name or name.lower() in seen:
                    continue
                seen.add(name.lower())
                try:
                    out.append(Organization(name=name))
                except Exception:
                    continue
        return out


@flowsint_enricher
class WebsiteToIndividuals(_PageEnricher):
    """[Web page] People (owners, founders, authors, team members) extracted from JSON-LD Person structured data."""

    OutputType = Individual
    RELATIONSHIP = "HAS_OWNER"

    @classmethod
    def name(cls) -> str:
        return "website_to_individuals"

    def build(self, item, data: Dict[str, str]) -> List[Individual]:
        seen = set()
        out: List[Individual] = []
        for html in data.values():
            jld = pe.extract_jsonld(html)
            for person in jld.get("individuals") or []:
                name = (person.get("name") or "").strip()
                if not name or name.lower() in seen:
                    continue
                seen.add(name.lower())
                try:
                    out.append(
                        Individual(
                            full_name=name,
                            job_title=person.get("job_title"),
                            email_addresses=person.get("emails") or None,
                            phone_numbers=person.get("phones") or None,
                            social_media_profiles=person.get("same_as") or None,
                            source="JSON-LD",
                        )
                    )
                except Exception:
                    continue
        return out


@flowsint_enricher
class WebsiteToSocialAccounts(_PageEnricher):
    """[Web page] Social media profile accounts extracted from JSON-LD sameAs and anchor links."""

    OutputType = SocialAccount
    RELATIONSHIP = "HAS_SOCIAL_ACCOUNT"

    @classmethod
    def name(cls) -> str:
        return "website_to_social_accounts"

    def build(self, item, data: Dict[str, str]) -> List[SocialAccount]:
        seen = set()
        out: List[SocialAccount] = []
        for html in data.values():
            for acc in pe.social_accounts_in(html):
                key = (acc["platform"], acc["username"].lower())
                if key in seen:
                    continue
                seen.add(key)
                try:
                    out.append(
                        SocialAccount(
                            username=Username(value=acc["username"], platform=acc["platform"]),
                            platform=acc["platform"],
                            profile_url=acc["profile_url"],
                        )
                    )
                except Exception:
                    continue
        return out


@flowsint_enricher
class WebsiteToWpAuthors(FetchEnricher):
    """[WordPress] Discovers site author/owner usernames from /author/<slug> links and /wp-json/wp/v2/users (fast timeout, ignores 401/403/404)."""

    InputType = Website
    OutputType = Username
    RELATIONSHIP = "HAS_AUTHOR"
    SOURCE = "WordPress"

    @classmethod
    def name(cls) -> str:
        return "website_to_wp_authors"

    @classmethod
    def category(cls) -> str:
        return "Website"

    @classmethod
    def key(cls) -> str:
        return "url"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return list(DEEP_PARAM)

    def label_of(self, item) -> str:
        return str(item.url)

    async def fetch(self, item) -> Dict[str, Any]:
        url = str(item.url)
        deep = str(self.params.get("deep") or "yes") == "yes"
        pages: Dict[str, str] = {}
        try:
            pages = await pe.fetch_pages(url, deep=deep, max_extra=4)
        except Exception:
            pages = {}
        wp_users = await pe.fetch_wp_users(url)
        return {"pages": pages, "wp_users": wp_users}

    def build(self, item, data: Dict[str, Any]) -> List[Any]:
        slug_to_name: Dict[str, str] = {}
        for user in data.get("wp_users") or []:
            slug = str(user.get("slug") or "").strip().lower()
            if not slug:
                continue
            name = (user.get("name") or "").strip()
            slug_to_name[slug] = name
        for html in (data.get("pages") or {}).values():
            for slug, label in pe.wp_authors_from_html(html).items():
                if slug not in slug_to_name or (not slug_to_name[slug] and label):
                    slug_to_name[slug] = label or ""

        out: List[Any] = []
        seen_individuals = set()
        for slug in sorted(slug_to_name):
            out.append((Username(value=slug, platform="wordpress"), "HAS_AUTHOR"))
            display = slug_to_name[slug]
            if display and display.lower() != slug and display.lower() not in seen_individuals:
                seen_individuals.add(display.lower())
                try:
                    out.append(
                        (
                            Individual(full_name=display, usernames=[slug], source="WordPress"),
                            "AUTHORED_BY",
                        )
                    )
                except Exception:
                    continue
        return out


InputType = WebsiteToWallets.InputType
OutputType = WebsiteToWallets.OutputType
