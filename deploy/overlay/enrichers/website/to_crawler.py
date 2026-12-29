from typing import List, Optional
from urllib.parse import urlparse

from pydantic import BaseModel
from tools.network.reconcrawl import ReconCrawlTool

from flowsint_core.core.enricher_base import Enricher
from flowsint_core.core.logger import Logger
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_enrichers.url_cleanup import canonicalize_url, is_junk_url
from flowsint_types.email import Email
from flowsint_types.phone import Phone
from flowsint_types.website import Website


class ReturnType(BaseModel):
    website: Website
    emails: Optional[Email]
    phones: Optional[Phone]


@flowsint_enricher
class WebsiteToCrawler(Enricher):
    """From website to crawler."""

    InputType = Website
    OutputType = ReturnType

    @classmethod
    def name(cls) -> str:
        return "website_to_crawler"

    @classmethod
    def category(cls) -> str:
        return "Website"

    @classmethod
    def key(cls) -> str:
        return "url"

    def is_same_domain(self, url: str, base_domain: str) -> bool:
        """Check if URL belongs to the same domain."""
        try:
            parsed_url = urlparse(url)
            parsed_base = urlparse(base_domain)
            return parsed_url.netloc == parsed_base.netloc
        except Exception:
            return False

    async def scan(self, data: List[InputType]) -> List[OutputType]:
        """Crawl websites to extract emails and phone numbers."""
        results = []

        for website in data:
            try:
                root_url = canonicalize_url(str(website.url)) or str(website.url)
                Logger.info(
                    self.sketch_id,
                    {"message": f"Starting comprehensive crawl of {root_url}"},
                )
                crawler = ReconCrawlTool()
                crawl_result = crawler.launch(
                    root_url,
                    {
                        "recursive": True,
                        "verify_ssl": True,
                        "max_pages": 500,
                        "timeout": 10,
                        "delay": 1.0,
                        "verbose": False,
                    },
                )
                website_result = {
                    "website": root_url,
                    "emails": [],
                    "phones": [],
                }
                seen_emails = set()
                seen_phones = set()
                for item in crawl_result:
                    if item.source_url and is_junk_url(item.source_url):
                        continue
                    Logger.info(
                        self.sketch_id, {"message": f"{item.type}: {item.value}"}
                    )
                    if item.source_url:
                        Logger.info(
                            self.sketch_id,
                            {"message": f"  Found on: {canonicalize_url(item.source_url)}"},
                        )
                    if item.type == "email":
                        val = str(item.value).strip().lower()
                        if val in seen_emails:
                            continue
                        try:
                            website_result["emails"].append(Email(email=val))
                            seen_emails.add(val)
                        except Exception as e:
                            Logger.warn(
                                self.sketch_id,
                                {
                                    "message": f"Skipping invalid email '{item.value}': {e}"
                                },
                            )
                    if item.type == "phone":
                        val = str(item.value).strip()
                        if val in seen_phones:
                            continue
                        try:
                            website_result["phones"].append(Phone(number=val))
                            seen_phones.add(val)
                        except Exception as e:
                            Logger.warn(
                                self.sketch_id,
                                {
                                    "message": f"Skipping invalid phone '{item.value}': {e}"
                                },
                            )

                Logger.info(
                    self.sketch_id,
                    {
                        "message": f"Crawl completed for {root_url}: {len(website_result['emails'])} emails, {len(website_result['phones'])} phones found."
                    },
                )

                results.append(website_result)

            except Exception as e:
                Logger.error(
                    self.sketch_id,
                    {"message": f"Error crawling {str(website.url)}: {str(e)}"},
                )
                results.append(
                    {
                        "website": str(website.url),
                        "emails": [],
                        "phones": [],
                    }
                )
                continue

        return results

    def postprocess(
        self, results: List[OutputType], original_input: List[InputType]
    ) -> List[OutputType]:
        for input_website, result in zip(original_input, results):
            website_url = result.get("website") or str(input_website.url)

            if self._graph_service:
                self.create_node(input_website)

                for email in result["emails"]:
                    self.create_node(email)
                    website_obj = Website(url=website_url)
                    self.create_relationship(website_obj, email, "HAS_EMAIL")
                    self.log_graph_message(
                        f"Found email {email.email} for website {website_url}"
                    )

                for phone in result["phones"]:
                    self.create_node(phone)
                    website_obj2 = Website(url=website_url)
                    self.create_relationship(website_obj2, phone, "HAS_PHONE")
                    self.log_graph_message(
                        f"Found phone {phone.number} for website {website_url}"
                    )

        return results


InputType = WebsiteToCrawler.InputType
OutputType = WebsiteToCrawler.OutputType
