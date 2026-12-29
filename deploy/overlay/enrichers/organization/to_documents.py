"""Organization -> public documents (PDF, DOCX, XLSX, PPTX) via free passive sources (urlscan + domain Wayback/sitemap if known)."""

from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.domain.to_documents import fetch_domain_documents, make_document_finding
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.finding import Finding
from flowsint_types.organization import Organization

PARAMS = [
    {
        "name": "max_results",
        "type": "string",
        "description": "Maximum number of public document URLs to emit (default 50, max 200).",
        "required": False,
        "default": "50",
    },
    {
        "name": "domain_override",
        "type": "string",
        "description": "Optional domain to search directly via Wayback/urlscan/sitemap (e.g. example.com).",
        "required": False,
        "default": "",
    },
]


def _org_name(item: Organization) -> str:
    name = item.name
    if isinstance(name, dict):
        name = name.get("name") or name.get("nom_complet") or ""
    return str(name or "").strip()


def _candidate_domain(item: Organization, override: str = "") -> str:
    if override.strip():
        raw = override.strip()
        if raw.startswith(("http://", "https://")):
            return (urlparse(raw).hostname or "").lower().strip(".")
        return raw.lower().strip(".")
    for attr in ("domain", "website", "url"):
        val = getattr(item, attr, None)
        if not val:
            continue
        s = str(val).strip()
        if s.startswith(("http://", "https://")):
            host = (urlparse(s).hostname or "").lower().strip(".")
            if host:
                return host
        elif "." in s and " " not in s:
            return s.lower().strip(".")
    return ""


@flowsint_enricher
class OrganizationToDocuments(FetchEnricher):
    """[Public Documents] Discovers exposed PDF, DOCX, XLSX, and PPTX documents for an organization via free passive sources (urlscan.io, plus Wayback CDX / sitemap when a domain is known)."""

    InputType = Organization
    OutputType = Finding
    RELATIONSHIP = "HAS_DOCUMENT"
    SOURCE = "Public Documents"

    @classmethod
    def name(cls) -> str:
        return "organization_to_documents"

    @classmethod
    def category(cls) -> str:
        return "Organization"

    @classmethod
    def key(cls) -> str:
        return "name"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return list(PARAMS)

    def label_of(self, item: Organization) -> str:
        return _org_name(item)

    async def fetch(self, item: Organization) -> Dict[str, Any]:
        params = getattr(self, "params", None) or {}
        try:
            max_results = max(1, min(int(float(params.get("max_results") or 50)), 200))
        except (TypeError, ValueError):
            max_results = 50
        dom = _candidate_domain(item, str(params.get("domain_override") or ""))
        docs: List[Tuple[str, str, Any]] = []
        if dom:
            docs.extend(await fetch_domain_documents(dom, max_results=max_results, include_crawl=True))
        else:
            org = _org_name(item).replace('"', "")
            if org:
                try:
                    key = oh.env("URLSCAN_API_KEY")
                    data = await oh.get_json(
                        "https://urlscan.io/api/v1/search/",
                        params={"q": f'page.title:"{org}"', "size": "50"},
                        headers={"api-key": key} if key else None,
                        timeout=30.0,
                        follow_redirects=False,
                    )
                    for res in (data.get("results") or []) if isinstance(data, dict) else []:
                        if not isinstance(res, dict):
                            continue
                        page = res.get("page") if isinstance(res.get("page"), dict) else {}
                        task = res.get("task") if isinstance(res.get("task"), dict) else {}
                        u = str(page.get("url") or task.get("url") or "").strip()
                        ts = str(task.get("time") or "")[:10] or None
                        if u:
                            docs.append((u, "urlscan.io", ts))
                except Exception:
                    pass
        return {"docs": docs[:max_results]}

    def build(self, item: Organization, data: Dict[str, Any]) -> List[Any]:
        out: List[Any] = []
        seen = set()
        for entry in data.get("docs") or []:
            if isinstance(entry, dict):
                url = str(entry.get("url") or "").strip()
                src = str(entry.get("source") or self.SOURCE)
                date = entry.get("date")
            elif isinstance(entry, (tuple, list)) and entry:
                url = str(entry[0] or "").strip()
                src = str(entry[1] if len(entry) > 1 and entry[1] else self.SOURCE)
                date = str(entry[2]) if len(entry) > 2 and entry[2] else None
            else:
                continue
            if not url or url in seen:
                continue
            seen.add(url)
            finding = make_document_finding(url, src, date=date)
            if finding is not None:
                out.append((finding, "HAS_DOCUMENT"))
        return out


InputType = OrganizationToDocuments.InputType
OutputType = OrganizationToDocuments.OutputType
