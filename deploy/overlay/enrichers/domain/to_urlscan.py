"""urlscan.io public search: what other people have already scanned for a domain.

Only the read-only Search API is used (`GET /api/v1/search`); nothing is submitted, so no traffic ever reaches the
target. Unauthenticated callers get 30 searches a minute per IP and only the last 30 days of scan history; an
optional URLSCAN_API_KEY in the vault lifts both.

Search documents carry the scanned URL, its IP, AS, country, title, status and HTTP Server header. They do not
carry urlscan's Wappalyzer technology list: that lives in the per-scan result JSON (`/api/v1/result/{uuid}/`),
which this module deliberately does not fetch.
"""

from typing import Any, Dict, List, Optional, Tuple

from flowsint_core.core.logger import Logger
from flowsint_core.utils import is_valid_domain
from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain
from flowsint_types.ip import Ip
from flowsint_types.technology import Technology
from flowsint_types.website import Website

SEARCH_URL = "https://urlscan.io/api/v1/search/"
# 30 searches a minute per IP without a key, so one call every 2.5 s leaves headroom for other users.
LIMIT = oh.RateLimiter(2.5)
MAX_SIZE = 100

PARAMS = [
    {
        "name": "max_results",
        "type": "string",
        "description": "Ask urlscan for at most this many scans (1-100). Results are newest first.",
        "required": False,
        "default": "20",
    },
    {
        "name": "URLSCAN_API_KEY",
        "type": "vaultSecret",
        "description": "Optional urlscan.io API key. Without it the search is limited to 30 calls a minute and the last 30 days.",
        "required": False,
    },
]


def _page(result: Dict[str, Any]) -> Dict[str, Any]:
    page = result.get("page")
    return page if isinstance(page, dict) else {}


def _task(result: Dict[str, Any]) -> Dict[str, Any]:
    task = result.get("task")
    return task if isinstance(task, dict) else {}


def _status_code(page: Dict[str, Any]) -> Optional[int]:
    raw = str(page.get("status") or "")
    return int(raw) if raw.isdigit() and 100 <= int(raw) <= 599 else None


def _domain_of(page: Dict[str, Any], task: Dict[str, Any]) -> Optional[Domain]:
    host = str(page.get("domain") or task.get("domain") or "").lower().strip(".")
    return Domain(domain=host) if host and is_valid_domain(host) else None


def _tech_names(value: Any) -> List[Tuple[str, Optional[str]]]:
    """urlscan lists technologies as objects ({name, version}) or as plain names."""
    out: List[Tuple[str, Optional[str]]] = []
    for entry in value or []:
        if isinstance(entry, dict):
            name, version = str(entry.get("name") or "").strip(), str(entry.get("version") or "").strip() or None
        else:
            name, version = str(entry).strip(), None
        if name:
            out.append((name, version))
    return out


def _server_tech(server: Any) -> Optional[Tuple[str, Optional[str]]]:
    """The HTTP Server header, split into name and version ("nginx/1.24.0")."""
    name, _, version = str(server or "").strip().partition("/")
    return (name.strip(), version.strip() or None) if name.strip() else None


class _UrlscanEnricher(FetchEnricher):
    """Shared search for the three urlscan enrichers; not registered itself."""

    InputType = Domain
    SOURCE = "urlscan.io"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return list(PARAMS)

    def label_of(self, item) -> str:
        return item.domain

    async def fetch(self, item) -> Dict[str, Any]:
        size = min(max(1, int(float(self.params.get("max_results") or 20))), MAX_SIZE)
        key = self.get_secret("URLSCAN_API_KEY")
        await LIMIT.wait()
        data = await oh.get_json(
            SEARCH_URL,
            params={"q": f"domain:{item.domain.lower()}", "size": str(size)},
            headers={"api-key": str(key)} if key else None,
            timeout=30.0,
            follow_redirects=False,
        )
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise oh.SourceError("urlscan.io answered something that is not a search result")
        days = data.get("search_date_limit_days")
        if days:
            Logger.warn(self.sketch_id, {"message": f"[urlscan.io] {item.domain}: this search only reaches back {days} days; add URLSCAN_API_KEY to the vault for the full history"})
        return data


@flowsint_enricher
class DomainToUrlscanScans(_UrlscanEnricher):
    """[urlscan.io] URLs other people have already scanned for this domain, newest first, with the page title, HTTP status and a link to the scan. Reads urlscan's public search only: nothing is submitted and nothing is sent to the target. No key needed (30 searches a minute, last 30 days)."""

    OutputType = Website
    RELATIONSHIP = "HAS_SCANNED_URL"

    @classmethod
    def name(cls) -> str:
        return "domain_to_urlscan_scans"

    def build(self, item, data: Dict[str, Any]) -> List[Website]:
        out: List[Website] = []
        seen: set = set()
        for result in data.get("results") or []:
            page, task = _page(result), _task(result)
            url = str(page.get("url") or task.get("url") or "")
            if not url or url in seen:
                continue
            seen.add(url)
            try:
                out.append(
                    Website(
                        url=url,
                        title=page.get("title") or None,
                        domain=_domain_of(page, task),
                        status_code=_status_code(page),
                        active=True,
                        # Website allows extra properties; these are what urlscan reports about the scan.
                        scan_uuid=task.get("uuid"),
                        scan_time=task.get("time"),
                        result_url=result.get("result"),
                        screenshot_url=result.get("screenshot"),
                        visibility=task.get("visibility"),
                        scan_method=task.get("method"),
                        ip=page.get("ip"),
                        asn=page.get("asn"),
                        asnname=page.get("asnname"),
                        country=page.get("country"),
                        server=page.get("server"),
                    )
                )
            except Exception:
                continue  # a URL the type refuses is dropped; the rest of the batch goes on
        return out


@flowsint_enricher
class DomainToUrlscanIps(_UrlscanEnricher):
    """[urlscan.io] IP addresses urlscan saw this domain resolve to in past scans, with the AS and country of each. Reads urlscan's public search only: nothing is submitted and nothing is sent to the target. No key needed (30 searches a minute, last 30 days)."""

    OutputType = Ip
    RELATIONSHIP = "RESOLVES_TO"

    @classmethod
    def name(cls) -> str:
        return "domain_to_urlscan_ips"

    def build(self, item, data: Dict[str, Any]) -> List[Ip]:
        out: List[Ip] = []
        seen: set = set()
        for result in data.get("results") or []:
            page = _page(result)
            address = str(page.get("ip") or "").strip()
            if not address or address in seen:
                continue
            try:
                out.append(Ip(address=address, country=page.get("country") or None, isp=page.get("asnname") or None, asn=page.get("asn") or None))
            except Exception:
                continue  # not an address the type accepts
            seen.add(address)
        return out


@flowsint_enricher
class DomainToUrlscanTechnologies(_UrlscanEnricher):
    """[urlscan.io] Web server software urlscan recorded for this domain in past scans (the HTTP Server header, plus any technology list a search document carries; urlscan keeps its Wappalyzer list in the per-scan result, which this enricher does not fetch). Reads urlscan's public search only: nothing is submitted and nothing is sent to the target. No key needed (30 searches a minute, last 30 days)."""

    OutputType = Technology
    RELATIONSHIP = "RUNS"

    @classmethod
    def name(cls) -> str:
        return "domain_to_urlscan_technologies"

    def build(self, item, data: Dict[str, Any]) -> List[Technology]:
        found: Dict[Tuple[str, Optional[str]], Technology] = {}
        for result in data.get("results") or []:
            page = _page(result)
            content = result.get("content") if isinstance(result.get("content"), dict) else {}
            server = _server_tech(page.get("server"))
            if server:
                found.setdefault(server, Technology(name=server[0], version=server[1], category="web-server", source="urlscan.io"))
            for name, version in _tech_names(page.get("technologies")) + _tech_names(content.get("technologies")):
                found.setdefault((name, version), Technology(name=name, version=version, source="urlscan.io"))
        return list(found.values())


InputType = Domain
OutputType = Website
