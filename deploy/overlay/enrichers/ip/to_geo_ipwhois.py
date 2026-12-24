"""ipwho.is geolocation: enrich an Ip node with its location and ISP.

https://ipwho.is/<ip> is free and keyless. The response carries continent, country, region, city,
latitude/longitude and a ``connection`` block (asn, isp, org, domain). The mapped Ip has the same
``address`` as the input, so it MERGEs onto the existing node and only adds the geo properties —
this is an enrichment of the input, not a new entity.
"""

import ipaddress
from typing import Any, Dict, List, Optional

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.ip import Ip

API = "https://ipwho.is/"
# Public API: one call every 1.5 s is polite and avoids throttling.
LIMIT = oh.RateLimiter(1.5)


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _float(value: Any) -> Optional[float]:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def ip_of(data: Dict[str, Any], address: str) -> Optional[Ip]:
    """One ipwho.is response as an enriched Ip, or None when the API reported a failure."""
    if not data.get("success", False):
        return None
    connection = _dict(data.get("connection"))
    country = data.get("country") or connection.get("org")
    return Ip(
        address=address,
        latitude=_float(data.get("latitude")),
        longitude=_float(data.get("longitude")),
        country=str(country) if country else None,
        city=data.get("city") or None,
        isp=connection.get("isp") or connection.get("org") or None,
        source="ipwho.is",
        asn=connection.get("asn"),
        region=data.get("region"),
        continent=data.get("continent"),
        timezone=data.get("timezone"),
    )


@flowsint_enricher
class IpToGeoIpwhois(FetchEnricher):
    """[ipwho.is] Geolocation and ISP for an IP address (country, city, coordinates, ASN). Free and keyless. The result enriches the IP node itself."""

    InputType = Ip
    OutputType = Ip
    RELATIONSHIP = "LOCATED_AT"
    SOURCE = "ipwho.is"

    @classmethod
    def name(cls) -> str:
        return "ip_to_geo_ipwhois"

    @classmethod
    def category(cls) -> str:
        return "Ip"

    @classmethod
    def key(cls) -> str:
        return "address"

    def label_of(self, item) -> str:
        return item.address

    async def fetch(self, item) -> Dict[str, Any]:
        address = item.address
        try:
            ipaddress.ip_address(address)  # validate before embedding it in the path
        except ValueError:
            raise oh.SourceError(f"not an IP address: {address!r}")
        await LIMIT.wait()
        data = await oh.get_json(f"{API}{address}", timeout=30.0)
        if not isinstance(data, dict):
            raise oh.SourceError("ipwho.is answered something that is not a JSON object")
        return data

    def build(self, item, data: Dict[str, Any]) -> List[Ip]:
        ip = ip_of(data, item.address)
        return [ip] if ip is not None else []


InputType = IpToGeoIpwhois.InputType
OutputType = IpToGeoIpwhois.OutputType
