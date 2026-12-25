"""Visual OSINT & AI Geolocation for an Image using Gemini Vision API + Google Search Grounding (Paid / LLM)."""

import base64
import json
import re
from typing import Any, Dict, List

import httpx

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.address import Location
from flowsint_types.domain import Domain
from flowsint_types.finding import Finding
from flowsint_types.image import Image
from flowsint_types.organization import Organization
from flowsint_types.phone import Phone

MAX_IMAGE_BYTES = 12 * 1024 * 1024

GEO_PROMPT = (
    "You are a visual OSINT and geolocation analyst supporting an authorized defensive/missing-persons investigation. "
    "Analyze this image carefully: architecture, street signs, road markings, storefronts, language/script, landmarks, "
    "vegetation, vehicles, phone numbers, domains, and lighting. "
    "Return ONLY a JSON object with keys: "
    '{"summary": "1-2 sentence assessment", '
    '"visual_clues": ["clue 1", "clue 2"], '
    '"locations": [{"address": "landmark or street if known", "city": "", "country": "", "confidence": "High|Medium|Low", "reasoning": ""}], '
    '"organizations": ["visible business or org name"], '
    '"domains": ["visible domain like example.com"], '
    '"phones": ["visible phone number"]}. '
    "Only report items grounded in what is actually visible in the image; leave lists empty if uncertain."
)


async def _call_gemini_vision(image_bytes: bytes, mime_type: str) -> Dict[str, Any]:
    key = oh.env("GEMINI_API_KEY")
    if not key:
        raise oh.SourceError(
            "GEMINI_API_KEY is not set on this container. Set FLOWSINT_GEMINI_API_KEY in Coolify env to enable Gemini Visual Geolocation."
        )
    model = oh.env("GEMINI_VISION_MODEL", "gemini-2.5-flash")
    b64 = base64.b64encode(image_bytes).decode("ascii")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    payload: Dict[str, Any] = {
        "contents": [
            {
                "parts": [
                    {"text": GEO_PROMPT},
                    {"inline_data": {"mime_type": mime_type, "data": b64}},
                ]
            }
        ],
        "tools": [{"google_search": {}}],
        "generationConfig": {"temperature": 0.1},
    }
    async with httpx.AsyncClient(timeout=90.0) as client:
        r = await client.post(url, params={"key": key}, json=payload)
    if r.status_code != 200:
        raise oh.SourceError(f"Gemini Vision HTTP {r.status_code}: {r.text[:160]}")
    body = r.json()
    parts = (((body.get("candidates") or [{}])[0].get("content") or {}).get("parts") or [])
    text = "\n".join(str(p.get("text") or "") for p in parts)
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return {"summary": text[:300] or "No structured geolocation returned", "locations": [], "organizations": [], "domains": [], "phones": []}
    return json.loads(m.group(0))


@flowsint_enricher
class ImageToGeolocateGemini(FetchEnricher):
    """[Paid / Gemini Vision + Search Grounding] Analyzes a photo's landmarks, street signs, storefronts, language, and environment to propose candidate Locations and extract visible organizations, domains, and phone numbers."""

    InputType = Image
    OutputType = Location
    RELATIONSHIP = "GEOLOCATED_NEAR"
    SOURCE = "Gemini Visual OSINT"

    @classmethod
    def name(cls) -> str:
        return "image_to_geolocate_gemini"

    @classmethod
    def category(cls) -> str:
        return "Image"

    @classmethod
    def key(cls) -> str:
        return "url"

    def label_of(self, item: Image) -> str:
        return item.url

    async def fetch(self, item: Image) -> Dict[str, Any]:
        async with httpx.AsyncClient(timeout=25.0, follow_redirects=True) as client:
            r = await client.get(item.url)
            r.raise_for_status()
            if len(r.content) > MAX_IMAGE_BYTES:
                raise ValueError(f"Image exceeds {MAX_IMAGE_BYTES // (1024 * 1024)} MB limit")
            mime = (r.headers.get("content-type") or "image/jpeg").split(";")[0].strip()
            if not mime.startswith("image/"):
                mime = "image/jpeg"
            return await _call_gemini_vision(r.content, mime)

    def build(self, item: Image, data: Dict[str, Any]) -> List[Any]:
        out: List[Any] = []
        for loc in (data.get("locations") or [])[:5]:
            if not isinstance(loc, dict):
                continue
            addr = (loc.get("address") or "").strip()
            city = (loc.get("city") or "").strip()
            country = (loc.get("country") or "").strip()
            label = ", ".join(x for x in (addr, city, country) if x)
            if label:
                out.append(
                    (
                        Location(
                            address=label,
                            city=city,
                            country=country,
                            zip=str(loc.get("zip") or ""),
                        ),
                        "GEOLOCATED_NEAR",
                    )
                )

        for org in (data.get("organizations") or [])[:10]:
            s = str(org).strip()
            if s:
                out.append((Organization(name=s), "DEPICTS_ORG"))

        for dom in (data.get("domains") or [])[:10]:
            s = str(dom).strip().lower()
            if "." in s and " " not in s:
                out.append((Domain(domain=s), "DEPICTS_DOMAIN"))

        for ph in (data.get("phones") or [])[:10]:
            s = str(ph).strip()
            if s:
                out.append((Phone(number=s), "DEPICTS_PHONE"))

        summary = str(data.get("summary") or "Visual OSINT analysis complete").strip()
        clues = data.get("visual_clues") or []
        out.append(
            (
                Finding(
                    finding_id=f"geo-gemini-{abs(hash(item.url)) % 10_000_000}",
                    title=f"Visual OSINT: {summary}"[:160],
                    severity="Medium" if data.get("locations") else "Info",
                    status="Info",
                    source="Gemini Visual OSINT",
                    summary=summary,
                    visual_clues="; ".join(str(c) for c in clues[:10]) if clues else None,
                ),
                "ANALYZED_AS",
            )
        )
        return out


InputType = ImageToGeolocateGemini.InputType
OutputType = ImageToGeolocateGemini.OutputType
