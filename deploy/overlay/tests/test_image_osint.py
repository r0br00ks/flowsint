"""Tests for Image OSINT Pack 1 (Image type, image_to_exif, image_to_geolocate_gemini) and Free-Only RunAll."""

import asyncio
import io
from unittest.mock import MagicMock

from PIL import Image as PilImage

from flowsint_enrichers.domain import machine_run_all as mra
from flowsint_enrichers.image import to_exif, to_geolocate_gemini
from flowsint_types.address import Location
from flowsint_types.domain import Domain
from flowsint_types.finding import Finding
from flowsint_types.image import Image
from flowsint_types.organization import Organization


def _make_jpeg_with_exif() -> bytes:
    img = PilImage.new("RGB", (64, 48), color=(120, 40, 40))
    exif = img.getexif()
    exif[271] = "Apple"           # Make
    exif[272] = "iPhone 15 Pro"   # Model
    exif[306] = "2026:12:20 14:30:00"  # DateTime
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif.tobytes())
    return buf.getvalue()


def test_image_to_exif_extracts_metadata_and_gps() -> None:
    raw = _make_jpeg_with_exif()
    parsed = to_exif.parse_image_bytes(raw)
    assert parsed["width"] == 64
    assert parsed["height"] == 48
    assert parsed["camera"] == "Apple iPhone 15 Pro"
    assert parsed["captured_at"] == "2026:12:20 14:30:00"
    assert len(parsed["sha256"]) == 64

    # Simulate GPS present
    parsed["gps_lat"] = 49.2827
    parsed["gps_lon"] = -123.1207
    enr = to_exif.ImageToExif(sketch_id="s1", scan_id="c1", graph_service=MagicMock())
    built = enr.build(Image(url="https://example.com/photo.jpg"), parsed)
    objs = [x[0] if isinstance(x, tuple) else x for x in built]
    locs = [o for o in objs if isinstance(o, Location)]
    findings = [o for o in objs if isinstance(o, Finding)]
    assert len(locs) == 1
    assert locs[0].latitude == 49.2827
    assert locs[0].longitude == -123.1207
    assert len(findings) == 1
    assert "iPhone 15 Pro" in (findings[0].title or "")


def test_image_to_geolocate_gemini_spawns_locations_orgs_domains() -> None:
    enr = to_geolocate_gemini.ImageToGeolocateGemini(sketch_id="s1", scan_id="c1", graph_service=MagicMock())
    data = {
        "summary": "Storefront in Vancouver, BC.",
        "visual_clues": ["Canadian street sign", "Techbrooks storefront"],
        "locations": [{"address": "Robson St", "city": "Vancouver", "country": "Canada", "confidence": "High"}],
        "organizations": ["Techbrooks"],
        "domains": ["techbrooks.ca"],
        "phones": ["+1-604-555-0199"],
    }
    built = enr.build(Image(url="https://example.com/street.jpg"), data)
    objs = [x[0] if isinstance(x, tuple) else x for x in built]
    assert any(isinstance(o, Location) and "Vancouver" in (o.address or "") for o in objs)
    assert any(isinstance(o, Organization) and o.name == "Techbrooks" for o in objs)
    assert any(isinstance(o, Domain) and o.domain == "techbrooks.ca" for o in objs)
    assert any(isinstance(o, Finding) and "Vancouver" in (o.title or "") for o in objs)


def test_run_all_excludes_bruteforce_slow_and_paid_tools() -> None:
    for bad in ("domain_to_subdomains_common", "domain_to_otx", "ip_to_ports_shodan", "domain_to_github_code", "image_to_geolocate_gemini"):
        assert any(w in bad for w in mra.SKIP_WORDS), f"{bad} should be excluded from default Free RunAll"


def test_exif_ignores_null_island_and_patch_location_optional(tmp_path) -> None:
    import importlib.util
    import pathlib

    enr = to_exif.ImageToExif(sketch_id="s1", scan_id="c1", graph_service=MagicMock())
    parsed = {
        "sha256": "a" * 64,
        "width": 100,
        "height": 100,
        "format": "JPEG",
        "camera": None,
        "captured_at": None,
        "software": None,
        "gps_lat": 0.0,
        "gps_lon": 0.0,
        "exif_count": 1,
    }
    built = enr.build(Image(url="flowsint://image/abc"), parsed)
    objs = [x[0] if isinstance(x, tuple) else x for x in built]
    assert not any(isinstance(o, Location) for o in objs)

    root = pathlib.Path(__file__).resolve().parents[3]
    target = tmp_path / "flowsint-types/src/flowsint_types/address.py"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((root / "flowsint-types/src/flowsint_types/address.py").read_text())
    spec = importlib.util.spec_from_file_location("patch_location_optional", root / "deploy/patch_location_optional.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.patch(tmp_path)
    assert "city: Optional[str]" in target.read_text()


def test_image_to_reverse_search_spawns_websites_domains_and_finding() -> None:
    from flowsint_enrichers.image import to_reverse_search
    from flowsint_types.website import Website

    enr = to_reverse_search.ImageToReverseSearch(sketch_id="s1", scan_id="c1", graph_service=MagicMock())
    data = {
        "summary": "Techbrooks storefront sign",
        "extracted_text": ["Techbrooks", "Vancouver"],
        "queries": ["Techbrooks Vancouver storefront"],
        "matches": [
            {"url": "https://techbrooks.ca/about", "title": "Techbrooks About", "source": "Tavily Visual Web Search"},
            {"url": "https://news.example.org/story", "title": "News Story", "source": "Tavily Visual Web Search"},
        ],
    }
    built = enr.build(Image(url="flowsint://image/abc123"), data)
    objs = [x[0] if isinstance(x, tuple) else x for x in built]
    assert any(isinstance(o, Website) and "techbrooks.ca" in str(o.url) for o in objs)
    assert any(isinstance(o, Domain) and o.domain == "techbrooks.ca" for o in objs)
    assert any(isinstance(o, Finding) and "2 web sighting(s)" in (o.title or "") for o in objs)
