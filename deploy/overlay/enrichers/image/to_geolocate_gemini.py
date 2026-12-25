"""Visual OSINT & AI Geolocation for an Image using Gemini Vision API (Paid / Opt-in).

Security & reliability:
  - Sends GEMINI_API_KEY in the ``x-goog-api-key`` header (never in the URL query string).
  - Downscales large camera photos (>1600px) to a compact JPEG before calling Gemini.
  - Automatically falls back from grounded (Google Search) to non-grounded Gemini Vision on HTTP 429
    so free-tier grounding quotas never cause a silent failure.
"""

import base64
import io
import json
import re
from typing import Any, Dict, List, Tuple

import httpx
from PIL import Image as PilImage

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.image.to_exif import load_image_bytes
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.address import Location
from flowsint_types.domain import Domain
from flowsint_types.finding import Finding
from flowsint_types.image import Image
from flowsint_types.organization import Organization
from flowsint_types.phone import Phone

MAX_IMAGE_BYTES = 12 * 1024 * 1024
MAX_DIM = 1600

GEO_PROMPT = (
    "You are a visual OSINT and geolocation analyst supporting an authorized defensive/missing-persons investigation. "
    "Analyze this image carefully: architecture, street signs, road markings, storefronts, language/script, landmarks, "
    "vegetation, vehicles, phone numbers, domains, clothing, indoor/outdoor clues, and lighting. "
    "Return ONLY a JSON object with keys: "
    '{"summary": "1-2 sentence assessment of what is in the photo and likely setting/location", '
    '"visual_clues": ["clue 1", "clue 2"], '
    '"locations": [{"address": "landmark or street if known", "city": "", "country": "", "confidence": "High|Medium|Low", "reasoning": ""}], '
    '"organizations": ["visible business or org name"], '
    '"domains": ["visible domain like example.com"], '
    '"phones": ["visible phone number"]}. '
    "Only report items grounded in what is actually visible in the image; leave lists empty if uncertain."
)


def shrink_image_for_vision(raw: bytes, mime_type: str) -> Tuple[bytes, str]:
    """Resize large camera photos (e.g. 4000x3000) to <=1600px JPEG so Vision API calls stay fast and small."""
    try:
        with PilImage.open(io.BytesIO(raw)) as img:
            w, h = img.size
            if max(w, h) <= MAX_DIM and len(raw) <= 1_500_000:
                return raw, mime_type
            img = img.convert("RGB")
            img.thumbnail((MAX_DIM, MAX_DIM))
            buf = io.BytesIO()
            img.save(buf, format="JPEG", quality=85)
            return buf.getvalue(), "image/jpeg"
    except Exception:
        return raw, mime_type


async def call_gemini_vision(image_bytes: bytes, mime_type: str, prompt: str = GEO_PROMPT) -> Dict[str, Any]:
    key = oh.env("GEMINI_API_KEY")
    if not key:
        raise oh.SourceError(
            "GEMINI_API_KEY is not set on this container. Set FLOWSINT_GEMINI_API_KEY in Coolify env to enable Gemini Visual OSINT."
        )
    primary_model = oh.env("GEMINI_VISION_MODEL", "gemini-2.5-flash")
    small_bytes, small_mime = shrink_image_for_vision(image_bytes, mime_type)
    b64 = base64.b64encode(small_bytes).decode("ascii")

    base_payload: Dict[str, Any] = {
        "contents": [
            {
                "parts": [
                    {"text": prompt},
                    {"inline_data": {"mime_type": small_mime, "data": b64}},
                ]
            }
        ],
        "generationConfig": {"temperature": 0.1},
    }

    # Try grounded first; if 429/400/403/404 (e.g. grounding quota), fall back immediately to non-grounded.
    attempts = [
        (primary_model, True),
        (primary_model, False),
    ]
    last_err = "no response"
    headers = {"x-goog-api-key": key, "Content-Type": "application/json"}

    async with httpx.AsyncClient(timeout=90.0) as client:
        for model, use_search in attempts:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
            payload = dict(base_payload)
            if use_search:
                payload["tools"] = [{"google_search": {}}]
            try:
                r = await client.post(url, headers=headers, json=payload)
            except httpx.HTTPError as e:
                last_err = f"{type(e).__name__}: {str(e)[:120]}"
                continue
            if r.status_code == 200:
                body = r.json()
                parts = (((body.get("candidates") or [{}])[0].get("content") or {}).get("parts") or [])
                text = "\n".join(str(p.get("text") or "") for p in parts)
                m = re.search(r"\{.*\}", text, re.S)
                if not m:
                    return {
                        "summary": text[:300] or "Visual OSINT analysis complete",
                        "visual_clues": [],
                        "locations": [],
                        "organizations": [],
                        "domains": [],
                        "phones": [],
                    }
                return json.loads(m.group(0))
            last_err = f"HTTP {r.status_code}: {r.text[:160]}"
            if r.status_code not in (400, 403, 404, 429, 500, 503):
                break

    raise oh.SourceError(f"Gemini Vision failed ({last_err})")


# Backwards-compatible alias for tests
_call_gemini_vision = call_gemini_vision


@flowsint_enricher
class ImageToGeolocateGemini(FetchEnricher):
    """[Paid / Gemini Vision] Analyzes a photo's landmarks, street signs, storefronts, language, and environment to propose candidate Locations and extract visible organizations, domains, and phone numbers."""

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
        raw, mime = await load_image_bytes(item.url, max_bytes=MAX_IMAGE_BYTES)
        return await call_gemini_vision(raw, mime, GEO_PROMPT)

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
                            city=city or "Unknown",
                            country=country or "Unknown",
                            zip=str(loc.get("zip") or "00000"),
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
