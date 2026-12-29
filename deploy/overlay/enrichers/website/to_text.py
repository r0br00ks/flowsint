from typing import List, Optional

import requests
from bs4 import BeautifulSoup

from flowsint_core.core.enricher_base import Enricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_enrichers.url_cleanup import clean_phrase_text
from flowsint_types.phrase import Phrase
from flowsint_types.website import Website


@flowsint_enricher
class WebsiteToText(Enricher):
    """Extracts cleaned, whitespace-normalized text from a webpage."""

    InputType = Website
    OutputType = Phrase

    @classmethod
    def name(cls) -> str:
        return "website_to_text"

    @classmethod
    def category(cls) -> str:
        return "Website"

    @classmethod
    def key(cls) -> str:
        return "website"

    async def scan(self, data: List[InputType]) -> List[OutputType]:
        results: List[OutputType] = []
        for website in data:
            text_data = self._extract_text(str(website.url))
            if text_data:
                phrase_obj = Phrase(text=text_data)
                results.append(phrase_obj)
        return results

    def _extract_text(self, website_url: str) -> Optional[str]:
        try:
            response = requests.get(website_url, timeout=8)
            response.raise_for_status()
            soup = BeautifulSoup(response.text, "html.parser")
            for tag in soup(["script", "style", "noscript"]):
                tag.decompose()
            raw = soup.get_text(separator="\n")
            cleaned = clean_phrase_text(raw)
            return cleaned or None
        except requests.exceptions.RequestException as e:
            print(f"Error fetching the URL: {e}")
            return None
        except Exception as e:
            print(f"An error occurred: {e}")
            return None

    def postprocess(
        self, results: List[OutputType], original_input: List[InputType]
    ) -> List[OutputType]:
        for input_website, result in zip(original_input, results):
            website_url = str(input_website.url)

            if self._graph_service:
                self.create_node(input_website)
                self.create_node(result)
                self.create_relationship(input_website, result, "HAS_INNER_TEXT")
                self.log_graph_message(
                    f"Extracted some text from the website {website_url}."
                )
        return results


InputType = WebsiteToText.InputType
OutputType = WebsiteToText.OutputType
