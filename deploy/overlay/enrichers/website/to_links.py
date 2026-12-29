from typing import List
from urllib.parse import urlparse

from reconspread import Crawler

from flowsint_core.core.enricher_base import Enricher
from flowsint_core.core.logger import Logger
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_enrichers.url_cleanup import canonicalize_url, is_junk_url, url_dedup_key
from flowsint_types.domain import Domain
from flowsint_types.website import Website


@flowsint_enricher
class WebsiteToLinks(Enricher):
    """From website to spread crawler that extracts domains and internal/external links."""

    InputType = Website
    OutputType = Website

    @classmethod
    def name(cls) -> str:
        return "website_to_links"

    @classmethod
    def category(cls) -> str:
        return "Website"

    @classmethod
    def key(cls) -> str:
        return "url"

    def extract_domain(self, url: str) -> str:
        """Extract domain from URL."""
        try:
            parsed_url = urlparse(url)
            return (parsed_url.hostname or parsed_url.netloc or "").lower()
        except Exception:
            return ""

    async def scan(self, data: List[InputType]) -> List[OutputType]:
        """Crawl websites using reconspread to extract internal and external links."""
        results = []

        for website in data:
            try:
                root_url = canonicalize_url(str(website.url)) or str(website.url)
                root_key = url_dedup_key(root_url)
                Logger.info(
                    self.sketch_id,
                    {"message": f"Starting reconspread crawl of {root_url}"},
                )

                main_domain = self.extract_domain(root_url)

                if self._graph_service:
                    self.create_node(website)
                    if main_domain:
                        domain_obj = Domain(domain=main_domain)
                        self.create_node(domain_obj)
                        self.create_relationship(
                            website, domain_obj, "BELONGS_TO_DOMAIN"
                        )
                        self.log_graph_message(
                            f"Website {root_url} belongs to domain {main_domain}"
                        )

                internal_urls = []
                external_urls = []
                external_domains = set()
                seen_keys = {root_key}

                def url_handler(url, is_external=False):
                    """Custom callback to handle URLs as they're discovered."""
                    if is_junk_url(url):
                        return
                    canon = canonicalize_url(url)
                    if not canon:
                        return
                    dedup_key = url_dedup_key(canon)
                    if dedup_key in seen_keys:
                        return
                    seen_keys.add(dedup_key)

                    if is_external:
                        external_urls.append(canon)
                        domain = self.extract_domain(canon)
                        if domain:
                            external_domains.add(domain)
                            if self._graph_service:
                                url_obj = Website(url=canon)
                                self.create_node(url_obj)
                                self.create_relationship(website, url_obj, "LINKS_TO")
                                self.log_graph_message(
                                    f"Website {root_url} links to external website {canon}"
                                )

                                if domain != main_domain:
                                    domain_obj_ext = Domain(domain=domain)
                                    self.create_node(domain_obj_ext)
                                    self.create_relationship(
                                        url_obj, domain_obj_ext, "BELONGS_TO_DOMAIN"
                                    )
                                    domain_obj_main = Domain(domain=main_domain)
                                    self.create_relationship(
                                        domain_obj_main, domain_obj_ext, "LINKS_TO"
                                    )
                                    self.log_graph_message(
                                        f"External website {canon} belongs to domain {domain}"
                                    )
                                    self.log_graph_message(
                                        f"Website {root_url} links to external domain {domain}"
                                    )
                        Logger.info(
                            self.sketch_id,
                            {"message": f"[EXTERNAL] Found: {canon} -> Domain: {domain}"},
                        )
                    else:
                        internal_urls.append(canon)
                        if self._graph_service:
                            internal_website = Website(url=canon)
                            self.create_node(internal_website)
                            self.create_relationship(
                                website, internal_website, "LINKS_TO"
                            )
                            self.log_graph_message(
                                f"Website {root_url} links to internal website {canon}"
                            )

                            if main_domain:
                                domain_obj_int = Domain(domain=main_domain)
                                self.create_relationship(
                                    internal_website,
                                    domain_obj_int,
                                    "BELONGS_TO_DOMAIN",
                                )
                        Logger.info(
                            self.sketch_id, {"message": f"[INTERNAL] Found: {canon}"}
                        )

                crawler = Crawler(
                    url=root_url,
                    recursive=True,
                    same_domain_only=False,
                    verbose=False,
                    _on_result_callback=url_handler,
                )

                crawler.fetch()
                crawler.extract_urls()
                crawl_results = crawler.get_results()

                for url in crawl_results.internal:
                    if is_junk_url(url):
                        continue
                    canon = canonicalize_url(url)
                    dk = url_dedup_key(canon)
                    if canon and dk not in seen_keys:
                        seen_keys.add(dk)
                        internal_urls.append(canon)

                for url in crawl_results.external:
                    if is_junk_url(url):
                        continue
                    canon = canonicalize_url(url)
                    dk = url_dedup_key(canon)
                    if canon and dk not in seen_keys:
                        seen_keys.add(dk)
                        external_urls.append(canon)
                        domain = self.extract_domain(canon)
                        if domain:
                            external_domains.add(domain)

                website_result = {
                    "website": root_url,
                    "main_domain": main_domain,
                    "internal_urls": internal_urls,
                    "external_urls": external_urls,
                    "external_domains": list(external_domains),
                }

                Logger.info(
                    self.sketch_id,
                    {
                        "message": f"Spread crawl completed for {root_url}: "
                        f"Main domain: {main_domain}, "
                        f"{len(internal_urls)} internal URLs, "
                        f"{len(external_urls)} external URLs, "
                        f"{len(external_domains)} external domains found."
                    },
                )

                results.append(website_result)

            except Exception as e:
                Logger.error(
                    self.sketch_id,
                    {"message": f"Error crawling {str(website.url)}: {str(e)}"},
                )

                main_domain = self.extract_domain(str(website.url))
                if self._graph_service:
                    self.create_node(website)
                    if main_domain:
                        domain_obj_err = Domain(domain=main_domain)
                        self.create_node(domain_obj_err)
                        self.create_relationship(
                            website, domain_obj_err, "BELONGS_TO_DOMAIN"
                        )
                        self.log_graph_message(
                            f"Website {str(website.url)} belongs to domain {main_domain}"
                        )

                results.append(
                    {
                        "website": str(website.url),
                        "main_domain": main_domain,
                        "internal_urls": [],
                        "external_urls": [],
                        "external_domains": [],
                    }
                )
                continue

        return results

    def postprocess(
        self, results: List[OutputType], original_input: List[InputType]
    ) -> List[OutputType]:
        return results


InputType = WebsiteToLinks.InputType
OutputType = WebsiteToLinks.OutputType
