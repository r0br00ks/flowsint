"""Reverse Image Sightings & Visual Web Pivot for an Image.

Supports two complementary engines:
  1. SerpAPI Google Lens (when SERPAPI_API_KEY is set and image URL is public HTTP/HTTPS).
  2. Gemini Visual Fingerprint + Tavily Web Search (works on BOTH uploaded phone photos
     ``flowsint://image/...`` AND public URLs): extracts distinctive visual text, logos,
     landmarks, brands, and targeted search queries via Gemini Vision, then searches the
     public web via Tavily to spawn matching Website, Domain, and Finding nodes.
"""

from typing import Any, Dict, List
from urllib.parse import quote_plus, urlparse

import httpx

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.image.to_exif import load_image_bytes
from flowsint_enrichers.image.to_geolocate_gemini import MAX_IMAGE_BYTES, call_gemini_vision
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain
from flowsint_types.finding import Finding
from flowsint_types.image import Image
from flowsint_types.website import Website

REVERSE_PROMPT = (
    "You are an OSINT visual investigator performing reverse-image web sighting discovery. "
    "Inspect this image and extract every distinctive, searchable detail (exact text on signs/shirts/badges, "
    "brand/logo names, landmarks, product models, store names, license/plate region, unique setting). "
    "Return ONLY a JSON object with keys: "
    '{"summary": "short description of the subject/scene", '
    '"extracted_text": ["visible text strings"], '
    '"search_queries": ["2 to 4 concise web search queries to find this exact place, brand, item, or photo online"]}. '
    "Only use details actually visible in the image."
)


async def _serpapi_lens(image_url: str, api_key: str) -> List[Dict[str, str]]:
    async with httpx.AsyncClient(timeout=35.0) as client:
        r = await client.get(
            "https://serpapi.com/search.json",
            params={"engine": "google_lens", "url": image_url, "api_key": api_key},
        )
    if r.status_code != 200:
        return []
    data = r.json()
    hits: List[Dict[str, str]] = []
    for item in (data.get("visual_matches") or [])[:12]:
        link = (item.get("link") or "").strip()
        if link.startswith(("http://", "https://")):
            hits.append(
                {
                    "url": link,
                    "title": str(item.get("title") or link)[:140],
                    "source": "Google Lens (SerpAPI)",
                }
            )
    return hits


async def _tavily_search(queries: List[str], api_key: str) -> List[Dict[str, str]]:
    hits: List[Dict[str, str]] = []
    seen: set = set()
    async with httpx.AsyncClient(timeout=25.0) as client:
        for q in queries[:3]:
            q = str(q).strip()
            if not q:
                continue
            try:
                r = await client.post(
                    "https://api.tavily.com/search",
                    json={"api_key": api_key, "query": q, "max_results": 5, "search_depth": "basic"},
                )
                if r.status_code != 200:
                    continue
                for res in (r.json().get("results") or []):
                    link = (res.get("url") or "").strip()
                    if link.startswith(("http://", "https://")) and link not in seen:
                        seen.add(link)
                        hits.append(
                            {
                                "url": link,
                                "title": str(res.get("title") or link)[:140],
                                "source": "Tavily Visual Web Search",
                            }
                        )
            except Exception:
                continue
    return hits


@flowsint_enricher
class ImageToReverseSearch(FetchEnricher):
    """[Visual OSINT / Reverse Search] Finds public web sightings for an uploaded photo or image URL using SerpAPI Google Lens (if configured) and Gemini Visual Fingerprinting + Tavily Web Search, spawning matching Website and Domain nodes."""

    InputType = Image
    OutputType = Website
    RELATIONSHIP = "FOUND_ON"
    SOURCE = "Reverse Image Search"

    @classmethod
    def name(cls) -> str:
        return "image_to_reverse_search"

    @classmethod
    def category(cls) -> str:
        return "Image"

    @classmethod
    def key(cls) -> str:
        return "url"

    def label_of(self, item: Image) -> str:
        return item.url

    async def fetch(self, item: Image) -> Dict[str, Any]:
        matches: List[Dict[str, str]] = []
        summary = ""
        queries: List[str] = []
        extracted_text: List[str] = []

        serp_key = oh.env("SERPAPI_API_KEY")
        if serp_key and item.url.startswith(("http://", "https://")):
            matches.extend(await _serpapi_lens(item.url, serp_key))

        # Visual fingerprint via Gemini Vision -> web sighting search via Tavily
        if oh.env("GEMINI_API_KEY"):
            raw, mime = await load_image_bytes(item.url, max_bytes=MAX_IMAGE_BYTES)
            fp = await call_gemini_vision(raw, mime, REVERSE_PROMPT)
            summary = str(fp.get("summary") or "").strip()
            extracted_text = [str(x).strip() for x in (fp.get("extracted_text") or []) if str(x).strip()]
            queries = [str(x).strip() for x in (fp.get("search_queries") or []) if str(x).strip()]

            tavily_key = oh.env("TAVILY_API_KEY")
            if tavily_key and queries:
                matches.extend(await _tavily_search(queries, tavily_key))

        return {
            "summary": summary,
            "extracted_text": extracted_text,
            "queries": queries,
            "matches": matches[:15],
        }

    def build(self, item: Image, data: Dict[str, Any]) -> List[Any]:
        out: List[Any] = []
        seen_urls: set = set()
        seen_domains: set = set()

        for m in data.get("matches") or []:
            u = m["url"]
            if u not in seen_urls:
                seen_urls.add(u)
                try:
                    out.append((Website(url=u), "FOUND_ON"))
                except Exception:
                    pass
            host = (urlparse(u).hostname or "").lower()
            if host and "." in host and host not in seen_domains:
                seen_domains.add(host)
                try:
                    out.append((Domain(domain=host), "SIGHTED_ON_DOMAIN"))
                except Exception:
                    pass

        manual_links = {}
        if item.url.startswith(("http://", "https://")):
            enc = quote_plus(item.url)
            manual_links = {
                "google_lens": f"https://lens.google.com/uploadbyurl?url={enc}",
                "yandex": f"https://yandex.com/images/search?rpt=imageview&url={enc}",
                "tineye": f"https://tineye.com/search?url={enc}",
            }

        count = len(seen_urls)
        summary = data.get("summary") or "Reverse image search complete"
        out.append(
            (
                Finding(
                    finding_id=f"revimg-{abs(hash(item.url)) % 10_000_000}",
                    title=f"Reverse Image: {count} web sighting(s) · {summary}"[:160],
                    severity="Medium" if count else "Info",
                    status="Info",
                    source="Reverse Image Search",
                    summary=summary,
                    extracted_text=", ".join(data.get("extracted_text") or []) or None,
                    search_queries="; ".join(data.get("queries") or []) or None,
                    **manual_links,
                ),
                "REVERSE_SEARCHED",
            )
        )
        return out


InputType = ImageToReverseSearch.InputType
OutputType = ImageToReverseSearch.OutputType
