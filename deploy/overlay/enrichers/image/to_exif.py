"""Extract EXIF metadata, GPS coordinates, camera/device info, dimensions, and SHA-256 from any Image (100% Free)."""

import hashlib
import io
import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

import httpx
from PIL import ExifTags, Image as PilImage

from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.address import Location
from flowsint_types.finding import Finding
from flowsint_types.image import Image

MAX_IMAGE_BYTES = 15 * 1024 * 1024
UPLOAD_SCHEME = "flowsint://image/"


async def load_image_bytes(url: str, max_bytes: int = MAX_IMAGE_BYTES) -> Tuple[bytes, str]:
    """Load raw image bytes + mime type from either an uploaded ``flowsint://image/<id>`` key in Redis or an HTTP(S) URL."""
    if url.startswith(UPLOAD_SCHEME):
        import redis

        img_id = url[len(UPLOAD_SCHEME) :].strip().strip("/")
        r = redis.from_url(
            os.environ.get("REDIS_URL", "redis://redis:6379/0"),
            socket_connect_timeout=3,
            socket_timeout=5,
            decode_responses=False,
        )
        raw = r.get(f"flowsint:img:{img_id}:bytes")
        if not raw:
            raise ValueError(f"Uploaded image {img_id} not found in Redis (expired or missing)")
        mime = "image/jpeg"
        meta_raw = r.get(f"flowsint:img:{img_id}:meta")
        if meta_raw:
            try:
                mime = json.loads(meta_raw.decode("utf-8")).get("mime") or mime
            except Exception:
                pass
        return raw, mime

    async with httpx.AsyncClient(timeout=25.0, follow_redirects=True) as client:
        r = await client.get(url)
        r.raise_for_status()
        if len(r.content) > max_bytes:
            raise ValueError(f"Image exceeds {max_bytes // (1024 * 1024)} MB limit")
        mime = (r.headers.get("content-type") or "image/jpeg").split(";")[0].strip()
        if not mime.startswith("image/"):
            mime = "image/jpeg"
        return r.content, mime


def _ratio_to_float(v: Any) -> float:
    try:
        return float(v)
    except Exception:
        if isinstance(v, tuple) and len(v) == 2 and v[1]:
            return float(v[0]) / float(v[1])
        return 0.0


def _dms_to_deg(dms: Any, ref: str) -> Optional[float]:
    if not isinstance(dms, (tuple, list)) or len(dms) != 3:
        return None
    d = _ratio_to_float(dms[0])
    m = _ratio_to_float(dms[1])
    s = _ratio_to_float(dms[2])
    deg = d + m / 60.0 + s / 3600.0
    if str(ref).upper() in ("S", "W"):
        deg = -deg
    return round(deg, 6)


def parse_image_bytes(raw: bytes) -> Dict[str, Any]:
    sha256 = hashlib.sha256(raw).hexdigest()
    with PilImage.open(io.BytesIO(raw)) as img:
        width, height = img.size
        fmt = img.format or "unknown"
        exif_obj = img.getexif()
        tags: Dict[str, Any] = {}
        gps_lat: Optional[float] = None
        gps_lon: Optional[float] = None

        if exif_obj:
            for tag_id, val in exif_obj.items():
                name = ExifTags.TAGS.get(tag_id, str(tag_id))
                if isinstance(val, bytes):
                    continue
                tags[name] = str(val).strip()

            # GPS IFD (0x8825 = 34853)
            try:
                gps_ifd = exif_obj.get_ifd(0x8825)
            except Exception:
                gps_ifd = {}
            if gps_ifd:
                gps_named = {ExifTags.GPSTAGS.get(k, str(k)): v for k, v in gps_ifd.items()}
                gps_lat = _dms_to_deg(gps_named.get("GPSLatitude"), gps_named.get("GPSLatitudeRef", "N"))
                gps_lon = _dms_to_deg(gps_named.get("GPSLongitude"), gps_named.get("GPSLongitudeRef", "E"))

        make = re.sub(r"\s+", " ", tags.get("Make") or "").strip()
        model = re.sub(r"\s+", " ", tags.get("Model") or "").strip()
        camera = " ".join(x for x in (make, model) if x).strip() or None
        captured_at = re.sub(r"\s+", " ", tags.get("DateTimeOriginal") or tags.get("DateTime") or "").strip() or None
        software = re.sub(r"\s+", " ", tags.get("Software") or "").strip() or None

        return {
            "sha256": sha256,
            "width": width,
            "height": height,
            "format": fmt,
            "camera": camera,
            "captured_at": captured_at,
            "software": software,
            "gps_lat": gps_lat,
            "gps_lon": gps_lon,
            "exif_count": len(tags),
        }


@flowsint_enricher
class ImageToExif(FetchEnricher):
    """[Free / Forensics] Extracts EXIF metadata, camera/phone model, capture timestamp, SHA-256 hash, and embedded GPS coordinates (spawning a Location node) from an Image URL."""

    InputType = Image
    OutputType = Location
    RELATIONSHIP = "CAPTURED_AT"
    SOURCE = "EXIF Forensics"

    @classmethod
    def name(cls) -> str:
        return "image_to_exif"

    @classmethod
    def category(cls) -> str:
        return "Image"

    @classmethod
    def key(cls) -> str:
        return "url"

    def label_of(self, item: Image) -> str:
        return item.url

    async def fetch(self, item: Image) -> Dict[str, Any]:
        raw, _mime = await load_image_bytes(item.url, max_bytes=MAX_IMAGE_BYTES)
        return parse_image_bytes(raw)

    def build(self, item: Image, data: Dict[str, Any]) -> List[Any]:
        out: List[Any] = []
        lat, lon = data.get("gps_lat"), data.get("gps_lon")
        has_real_gps = lat is not None and lon is not None and not (abs(lat) < 1e-6 and abs(lon) < 1e-6)
        if has_real_gps:
            out.append(
                (
                    Location(
                        address=f"{lat}, {lon}",
                        city="Unknown",
                        country="Unknown",
                        zip="00000",
                        latitude=lat,
                        longitude=lon,
                    ),
                    "CAPTURED_AT",
                )
            )

        summary_parts = [f"{data['format']} {data['width']}x{data['height']}"]
        if data.get("camera"):
            summary_parts.append(f"Camera: {data['camera']}")
        if data.get("captured_at"):
            summary_parts.append(f"Captured: {data['captured_at']}")
        if has_real_gps:
            summary_parts.append(f"GPS: {lat}, {lon}")
        elif data.get("exif_count", 0) == 0:
            summary_parts.append("EXIF stripped (common on social media / messaging apps)")

        out.append(
            (
                Finding(
                    finding_id=f"exif-{data['sha256'][:12]}",
                    title=f"EXIF: {' · '.join(summary_parts)}"[:160],
                    severity="Medium" if has_real_gps else "Info",
                    status="Info",
                    source="EXIF Forensics",
                    sha256=data["sha256"],
                    camera=data.get("camera"),
                    captured_at=data.get("captured_at"),
                    software=data.get("software"),
                    gps=f"{lat}, {lon}" if has_real_gps else None,
                ),
                "HAS_METADATA",
            )
        )
        return out


InputType = ImageToExif.InputType
OutputType = ImageToExif.OutputType
