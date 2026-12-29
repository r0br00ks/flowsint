"""Shared ParamsEnricher base classes for Shodan and ZoomEye exposed-host & device discovery."""

from typing import Any, Dict, List

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.exposure_helpers import (
    MAX_HOSTS_CAP,
    build_ip_kwargs,
    build_shodan_query,
    build_zoomeye_query,
    classify_device,
    extract_shodan_fields,
    extract_zoomeye_fields,
    parse_max_pages,
)
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_types.ip import Ip

DEVICE_SEARCH_PARAMS: List[Dict[str, Any]] = [
    {
        "name": "query_override",
        "type": "string",
        "description": "Optional free-form Shodan/ZoomEye dork override (replaces the default node-based query).",
        "required": False,
        "default": "",
    },
    {
        "name": "max_pages",
        "type": "string",
        "description": "Number of result pages to fetch (default 1, max 5).",
        "required": False,
        "default": "1",
    },
    {
        "name": "country",
        "type": "string",
        "description": "Optional 2-letter ISO country filter (e.g. US, DE).",
        "required": False,
        "default": "",
    },
    {
        "name": "port",
        "type": "string",
        "description": "Optional TCP/UDP port filter (e.g. 443, 554, 161).",
        "required": False,
        "default": "",
    },
    {
        "name": "extra_query",
        "type": "string",
        "description": "Optional extra dork filter appended to the query.",
        "required": False,
        "default": "",
    },
]


class _BaseShodanDeviceSearch(FetchEnricher):
    """Not registered itself; subclasses define InputType, category, key, and base_query()."""

    OutputType = Ip
    RELATIONSHIP = "HAS_EXPOSED_HOST"
    SOURCE = "Shodan"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return list(DEVICE_SEARCH_PARAMS)

    def base_query(self, item: Any) -> str:
        raise NotImplementedError

    def _effective_query(self, item: Any) -> str:
        params = getattr(self, "params", None) or {}
        override = str(params.get("query_override") or "").strip()
        if override:
            return override
        return build_shodan_query(
            self.base_query(item),
            country=params.get("country", ""),
            port=params.get("port", ""),
            extra_query=params.get("extra_query", ""),
        )

    async def fetch(self, item: Any) -> Dict[str, Any]:
        key = oh.env("SHODAN_API_KEY")
        if not key:
            raise oh.SourceError("SHODAN_API_KEY is not set on this container")
        query = self._effective_query(item)
        if not query:
            raise oh.SourceError("No Shodan query could be constructed for this node")
        params = getattr(self, "params", None) or {}
        max_pages = parse_max_pages(params.get("max_pages"), default=1, maximum=5)

        matches: List[Dict[str, Any]] = []
        total = 0
        for page in range(1, max_pages + 1):
            r = await oh.get(
                "https://api.shodan.io/shodan/host/search",
                params={"key": key, "query": query, "page": page},
                ok=(200, 401, 403, 404),
            )
            if r.status_code in (401, 403):
                raise oh.SourceError(f"Shodan rejected search (HTTP {r.status_code}); check API plan/key.")
            if r.status_code == 404:
                break
            body = r.json() if hasattr(r, "json") else {}
            if page == 1:
                total = int(body.get("total") or 0)
            page_matches = body.get("matches") or []
            if not page_matches:
                break
            matches.extend(page_matches)
            if total and len(matches) >= total:
                break
        return {"matches": matches, "total": total, "query": query}

    def build(self, item: Any, data: Dict[str, Any]) -> List[Ip]:
        context = str(data.get("query") or self.label_of(item) or "")
        out: List[Ip] = []
        seen = set()
        for m in (data.get("matches") or [])[: MAX_HOSTS_CAP * 2]:
            if not isinstance(m, dict):
                continue
            fields = extract_shodan_fields(m)
            addr = fields["address"]
            if not addr or addr in seen:
                continue
            seen.add(addr)
            finding_type = classify_device(
                port=fields.get("port"),
                product=fields.get("product") or "",
                banner=fields.get("banner") or "",
                extra_text=fields.get("extra_text") or "",
                default="exposed_host",
            )
            kwargs = build_ip_kwargs(fields, source="Shodan", finding_type=finding_type, context_label=context)
            try:
                out.append(Ip(**kwargs))
            except Exception:
                continue
            if len(out) >= MAX_HOSTS_CAP:
                break
        return out


class _BaseZoomEyeDeviceSearch(FetchEnricher):
    """Not registered itself; subclasses define InputType, category, key, and base_query()."""

    OutputType = Ip
    RELATIONSHIP = "HAS_EXPOSED_HOST"
    SOURCE = "ZoomEye"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return list(DEVICE_SEARCH_PARAMS)

    def base_query(self, item: Any) -> str:
        raise NotImplementedError

    def _effective_query(self, item: Any) -> str:
        params = getattr(self, "params", None) or {}
        override = str(params.get("query_override") or "").strip()
        if override:
            return override
        return build_zoomeye_query(
            self.base_query(item),
            country=params.get("country", ""),
            port=params.get("port", ""),
            extra_query=params.get("extra_query", ""),
        )

    async def fetch(self, item: Any) -> Dict[str, Any]:
        key = oh.env("ZOOMEYE_API_KEY")
        if not key:
            raise oh.SourceError("ZOOMEYE_API_KEY is not set on this container")
        query = self._effective_query(item)
        if not query:
            raise oh.SourceError("No ZoomEye query could be constructed for this node")
        params = getattr(self, "params", None) or {}
        max_pages = parse_max_pages(params.get("max_pages"), default=1, maximum=5)

        matches: List[Dict[str, Any]] = []
        total = 0
        for page in range(1, max_pages + 1):
            r = await oh.get(
                "https://api.zoomeye.ai/host/search",
                params={"query": query, "page": page},
                headers={"API-KEY": key},
                ok=(200, 401, 403, 404),
                follow_redirects=False,
            )
            if r.status_code in (401, 403):
                raise oh.SourceError(f"ZoomEye rejected search (HTTP {r.status_code}); check API plan/key.")
            if r.status_code == 404:
                break
            body = r.json() if hasattr(r, "json") else {}
            if page == 1:
                total = int(body.get("total") or 0)
            page_matches = body.get("matches") or []
            if not page_matches:
                break
            matches.extend(page_matches)
            if total and len(matches) >= total:
                break
        return {"matches": matches, "total": total, "query": query}

    def build(self, item: Any, data: Dict[str, Any]) -> List[Ip]:
        context = str(data.get("query") or self.label_of(item) or "")
        out: List[Ip] = []
        seen = set()
        for m in (data.get("matches") or [])[: MAX_HOSTS_CAP * 2]:
            if not isinstance(m, dict):
                continue
            fields = extract_zoomeye_fields(m)
            addr = fields["address"]
            if not addr or addr in seen:
                continue
            seen.add(addr)
            finding_type = classify_device(
                port=fields.get("port"),
                product=fields.get("product") or "",
                banner=fields.get("banner") or "",
                extra_text=fields.get("extra_text") or "",
                default="exposed_host",
            )
            kwargs = build_ip_kwargs(fields, source="ZoomEye", finding_type=finding_type, context_label=context)
            try:
                out.append(Ip(**kwargs))
            except Exception:
                continue
            if len(out) >= MAX_HOSTS_CAP:
                break
        return out
