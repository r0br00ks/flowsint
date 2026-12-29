"""Shared classification, query-building, and finding-label helpers for Shodan/ZoomEye enrichers."""

import re
from typing import Any, Dict, List, Optional

MAX_PAGES_LIMIT = 5
MAX_HOSTS_CAP = 200

_IOT_CAMERA_PORTS = {554, 8554, 37777, 34567}
_DB_PORTS = {1433, 1521, 3306, 5432, 6379, 9200, 9300, 11211, 27017}
_WEB_PORTS = {80, 443, 8000, 8008, 8080, 8081, 8443, 8888}
_NET_PORTS = {161, 162, 179}

_IOT_CAMERA_RE = re.compile(
    r"\b(camera|ipcam|webcam|rtsp|onvif|hikvision|dahua|axis|reolink|foscam|amcrest|nvr|dvr|cctv)\b",
    re.I,
)
_SWITCH_ROUTER_RE = re.compile(
    r"\b(cisco|juniper|mikrotik|ubiquiti|unifi|edgeos|routeros|aruba|fortinet|fortigate|palo\s*alto|"
    r"sonicwall|switch|router|gateway|firewall|ios\s*xe|junos|netgear|tp-link|d-link|zyxel|sophos|watchguard|bgp|snmp)\b",
    re.I,
)
_DATABASE_RE = re.compile(
    r"\b(postgres|postgresql|mysql|mariadb|mongodb|mongo|redis|elasticsearch|opensearch|"
    r"mssql|sql\s*server|oracle\s*db|cassandra|couchdb|memcached|influxdb|clickhouse)\b",
    re.I,
)
_WEB_SERVER_RE = re.compile(
    r"\b(http|https|nginx|apache|httpd|iis|caddy|traefik|tomcat|jetty|gunicorn|uvicorn|lighttpd|openresty|cloudflare)\b",
    re.I,
)


def parse_max_pages(raw: Any, default: int = 1, maximum: int = MAX_PAGES_LIMIT) -> int:
    """Parse max_pages safely and clamp to [1, maximum]."""
    try:
        n = int(float(str(raw).strip())) if raw is not None and str(raw).strip() != "" else default
    except (TypeError, ValueError):
        n = default
    return max(1, min(n, maximum))


def _clean_filter(val: Any) -> str:
    return str(val or "").strip()


def build_shodan_query(base_query: str, country: Any = "", port: Any = "", extra_query: Any = "") -> str:
    """Compose a Shodan search query with optional country, port, and free-form dork filters."""
    parts: List[str] = []
    base = _clean_filter(base_query)
    if base:
        parts.append(base)
    c = re.sub(r"[^A-Za-z]", "", _clean_filter(country)).upper()
    if c:
        parts.append(f"country:{c}")
    p = re.sub(r"[^0-9]", "", _clean_filter(port))
    if p:
        parts.append(f"port:{p}")
    extra = _clean_filter(extra_query)
    if extra:
        parts.append(extra)
    return " ".join(parts).strip()


def build_zoomeye_query(base_query: str, country: Any = "", port: Any = "", extra_query: Any = "") -> str:
    """Compose a ZoomEye search query with optional country, port, and free-form dork filters."""
    parts: List[str] = []
    base = _clean_filter(base_query)
    if base:
        parts.append(base)
    c = re.sub(r"[^A-Za-z]", "", _clean_filter(country)).upper()
    if c:
        parts.append(f'country:"{c}"')
    p = re.sub(r"[^0-9]", "", _clean_filter(port))
    if p:
        parts.append(f"port:{p}")
    extra = _clean_filter(extra_query)
    if extra:
        parts.append(extra)
    return " ".join(parts).strip()


def _to_int_port(value: Any) -> Optional[int]:
    try:
        p = int(value)
        return p if 1 <= p <= 65535 else None
    except (TypeError, ValueError):
        return None


def classify_device(
    port: Any = None,
    product: str = "",
    banner: str = "",
    extra_text: str = "",
    default: str = "exposed_host",
) -> str:
    """Classify an exposed host/service into a clear Maltego-style finding type."""
    p = _to_int_port(port)
    text = " ".join(str(x or "") for x in (product, banner, extra_text))

    if p in _IOT_CAMERA_PORTS or _IOT_CAMERA_RE.search(text):
        return "iot_camera"
    if _SWITCH_ROUTER_RE.search(text) or p in _NET_PORTS:
        return "switch_router"
    if p in _DB_PORTS or _DATABASE_RE.search(text):
        return "database"
    if p in _WEB_PORTS or _WEB_SERVER_RE.search(text):
        return "web_server"
    return default


def extract_shodan_fields(match: Dict[str, Any]) -> Dict[str, Any]:
    """Extract normalized host/banner/location properties from a Shodan match object."""
    loc = match.get("location") if isinstance(match.get("location"), dict) else {}
    port = _to_int_port(match.get("port"))
    product = str(match.get("product") or "").strip()
    version = str(match.get("version") or "").strip()
    raw_banner = str(match.get("data") or "").strip().replace("\r", " ").replace("\n", " ")
    banner = " ".join(x for x in (product, version) if x) or raw_banner[:140]
    shodan_meta = match.get("_shodan") if isinstance(match.get("_shodan"), dict) else {}
    module = str(shodan_meta.get("module") or "").strip()
    hostnames = match.get("hostnames") if isinstance(match.get("hostnames"), list) else []
    return {
        "address": str(match.get("ip_str") or "").strip(),
        "port": port,
        "product": product or None,
        "version": version or None,
        "banner": banner[:180] if banner else None,
        "module": module or None,
        "country": loc.get("country_name") or loc.get("country_code") or None,
        "city": loc.get("city") or None,
        "isp": match.get("isp") or match.get("org") or None,
        "org": match.get("org") or None,
        "hostnames": ", ".join(str(h) for h in hostnames[:5]) if hostnames else None,
        "extra_text": f"{module} {match.get('devicetype') or ''} {raw_banner[:240]}",
    }


def extract_zoomeye_fields(match: Dict[str, Any]) -> Dict[str, Any]:
    """Extract normalized host/banner/location properties from a ZoomEye match object."""
    portinfo = match.get("portinfo") if isinstance(match.get("portinfo"), dict) else {}
    geoinfo = match.get("geoinfo") if isinstance(match.get("geoinfo"), dict) else {}
    country_obj = geoinfo.get("country") if isinstance(geoinfo.get("country"), dict) else {}
    country_names = country_obj.get("names") if isinstance(country_obj.get("names"), dict) else {}
    city_obj = geoinfo.get("city") if isinstance(geoinfo.get("city"), dict) else {}
    city_names = city_obj.get("names") if isinstance(city_obj.get("names"), dict) else {}

    port = _to_int_port(portinfo.get("port") if portinfo else match.get("port"))
    product = str(portinfo.get("app") or portinfo.get("service") or match.get("app") or "").strip()
    version = str(portinfo.get("version") or "").strip()
    raw_banner = str(portinfo.get("banner") or "").strip().replace("\r", " ").replace("\n", " ")
    device = str(portinfo.get("device") or match.get("device") or "").strip()
    banner = " ".join(x for x in (product, version) if x) or raw_banner[:140]
    isp = geoinfo.get("isp") or geoinfo.get("organization") or match.get("isp") or None

    return {
        "address": str(match.get("ip") or "").strip(),
        "port": port,
        "product": product or None,
        "version": version or None,
        "banner": banner[:180] if banner else None,
        "module": device or None,
        "country": country_names.get("en") or country_obj.get("code") or None,
        "city": city_names.get("en") or None,
        "isp": isp,
        "org": geoinfo.get("organization") or None,
        "hostnames": str(portinfo.get("hostname") or "").strip() or None,
        "extra_text": f"{device} {portinfo.get('service') or ''} {portinfo.get('extrainfo') or ''} {raw_banner[:240]}",
    }


def build_ip_kwargs(
    fields: Dict[str, Any],
    source: str,
    finding_type: str,
    context_label: str = "",
) -> Dict[str, Any]:
    """Assemble Ip(...) kwargs with visible finding_type, device_type, source, and banner metadata."""
    device_type = classify_device(
        port=fields.get("port"),
        product=fields.get("product") or "",
        banner=fields.get("banner") or "",
        extra_text=fields.get("extra_text") or "",
        default="exposed_host",
    )
    summary_parts = [f"[{finding_type}]" if finding_type == device_type else f"[{finding_type}/{device_type}]", source]
    if context_label:
        summary_parts.append(context_label)
    if fields.get("port"):
        summary_parts.append(f"port {fields['port']}")
    if fields.get("banner"):
        summary_parts.append(str(fields["banner"])[:80])
    elif fields.get("product"):
        summary_parts.append(str(fields["product"])[:60])
    summary = " | ".join(summary_parts)[:200]

    kwargs: Dict[str, Any] = {
        "address": fields["address"],
        "finding_type": finding_type,
        "device_type": device_type,
        "source": source,
        "title": summary,
        "description": summary,
    }
    for k in ("country", "city", "isp", "port", "product", "version", "banner", "org", "hostnames"):
        if fields.get(k) is not None:
            kwargs[k] = fields[k]
    if context_label:
        kwargs["query_context"] = context_label
    return kwargs
