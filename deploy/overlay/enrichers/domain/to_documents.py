"""Domain -> public documents (PDF, DOCX, XLSX, PPTX) via free passive sources (Wayback CDX, urlscan, robots/sitemap/crawl)."""

import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain
from flowsint_types.finding import Finding

DOC_EXTENSIONS = (".pdf", ".docx", ".xlsx", ".pptx")
DOC_LINK_RE = re.compile(r"""(?:href|src)=["']([^"'#]+?\.(?:pdf|docx|xlsx|pptx)(?:\?[^"']*)?)["']""", re.I)
PLAIN_URL_RE = re.compile(r"""https?://[^\s"'<>]+?\.(?:pdf|docx|xlsx|pptx)(?:\?[^\s"'<>]*)?""", re.I)
LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)

PARAMS = [
    {
        "name": "max_results",
        "type": "string",
        "description": "Maximum number of public document URLs to emit (default 100, max 250).",
        "required": False,
        "default": "100",
    },
    {
        "name": "include_crawl",
        "type": "select",
        "description": "Also inspect robots.txt, sitemap.xml, and homepage links for document URLs.",
        "required": False,
        "default": "yes",
        "options": [
            {"label": "Yes", "value": "yes"},
            {"label": "No (Wayback + urlscan only)", "value": "no"},
        ],
    },
]


def _doc_ext(url: str) -> Optional[str]:
    path = (urlparse(url).path or "").lower()
    for ext in DOC_EXTENSIONS:
        if path.endswith(ext):
            return ext[1:].upper()
    return None


def _doc_filename(url: str) -> str:
    path = (urlparse(url).path or "").rstrip("/")
    name = path.rsplit("/", 1)[-1] if "/" in path else path
    return name or url[:80]


def _doc_finding_id(url: str, ext: str) -> str:
    digest = hashlib.sha1(url.encode("utf-8", errors="ignore")).hexdigest()[:12]
    return f"doc-{ext.lower()}-{digest}"


def _extract_doc_urls_from_text(text: str, base_url: str, target_domain: str) -> List[str]:
    candidates: List[str] = []
    for m in DOC_LINK_RE.findall(text):
        candidates.append(urljoin(base_url, m.strip()))
    for m in LOC_RE.findall(text):
        candidates.append(m.strip())
    for m in PLAIN_URL_RE.findall(text):
        candidates.append(m.strip())

    out: List[str] = []
    seen = set()
    dom = target_domain.lower().strip(".")
    for u in candidates:
        if not u.startswith(("http://", "https://")):
            continue
        host = (urlparse(u).hostname or "").lower().strip(".")
        if dom and host and host != dom and not host.endswith("." + dom):
            continue
        if not _doc_ext(u):
            continue
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def make_document_finding(url: str, discovery_source: str, date: Optional[str] = None) -> Optional[Finding]:
    """Build a clearly labeled Finding(finding_type='document') for a discovered document URL."""
    ext = _doc_ext(url)
    if not ext:
        return None
    filename = _doc_filename(url)
    return Finding(
        finding_id=_doc_finding_id(url, ext),
        title=f"[document/{ext}] {filename}"[:160],
        severity="Info",
        status="Open",
        url=url,
        date=date or None,
        source=discovery_source,
        finding_type="document",
        extension=ext,
        discovery_source=discovery_source,
    )


async def fetch_domain_documents(domain: str, max_results: int = 100, include_crawl: bool = True) -> List[Tuple[str, str, Optional[str]]]:
    """Collect (url, source_label, timestamp) tuples from free passive sources."""
    dom = domain.lower().strip(".")
    cap = max(1, min(max_results, 250))
    found: List[Tuple[str, str, Optional[str]]] = []
    seen = set()

    def _add(u: str, src: str, ts: Optional[str] = None) -> None:
        if not u or u in seen or len(found) >= cap:
            return
        if not _doc_ext(u):
            return
        seen.add(u)
        found.append((u, src, ts))

    # 1. Wayback Machine CDX API (free, no key)
    try:
        rows = await oh.get_json(
            "https://web.archive.org/cdx/search/cdx",
            params={
                "url": f"{dom}/*",
                "output": "json",
                "fl": "original,statuscode,timestamp",
                "collapse": "urlkey",
                "filter": "statuscode:200",
                "limit": str(min(cap * 3, 500)),
            },
            timeout=60.0,
            retries=2,
        )
        for row in (rows[1:] if isinstance(rows, list) and len(rows) > 1 else []):
            if isinstance(row, list) and row:
                orig = str(row[0] or "").strip()
                ts = str(row[2])[:10] if len(row) > 2 and row[2] else None
                _add(orig, "Wayback Machine", ts)
    except Exception:
        pass

    # 2. urlscan.io public search API (free, no key required)
    if len(found) < cap:
        try:
            key = oh.env("URLSCAN_API_KEY")
            data = await oh.get_json(
                "https://urlscan.io/api/v1/search/",
                params={"q": f"domain:{dom}", "size": "50"},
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
                _add(u, "urlscan.io", ts)
        except Exception:
            pass

    # 3. robots.txt, sitemap.xml, and homepage links (free, best-effort)
    if include_crawl and len(found) < cap:
        for path, label in (("/robots.txt", "robots.txt"), ("/sitemap.xml", "sitemap.xml"), ("/", "homepage crawl")):
            if len(found) >= cap:
                break
            target_url = f"https://{dom}{path}"
            try:
                r = await oh.get(target_url, timeout=15.0, retries=1, ok=(200,))
                text = getattr(r, "text", "") or ""
                for u in _extract_doc_urls_from_text(text, target_url, dom):
                    _add(u, label, None)
            except Exception:
                continue

    return found


@flowsint_enricher
class DomainToDocuments(FetchEnricher):
    """[Public Documents] Discovers exposed PDF, DOCX, XLSX, and PPTX documents via Wayback CDX, urlscan.io, and robots.txt/sitemap.xml/homepage links (free, no paid key)."""

    InputType = Domain
    OutputType = Finding
    RELATIONSHIP = "HAS_DOCUMENT"
    SOURCE = "Public Documents"

    @classmethod
    def name(cls) -> str:
        return "domain_to_documents"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return list(PARAMS)

    def label_of(self, item: Domain) -> str:
        return item.domain

    async def fetch(self, item: Domain) -> Dict[str, Any]:
        params = getattr(self, "params", None) or {}
        try:
            max_results = max(1, min(int(float(params.get("max_results") or 100)), 250))
        except (TypeError, ValueError):
            max_results = 100
        include_crawl = str(params.get("include_crawl") or "yes").lower() != "no"
        docs = await fetch_domain_documents(item.domain, max_results=max_results, include_crawl=include_crawl)
        return {"docs": docs}

    def build(self, item: Domain, data: Dict[str, Any]) -> List[Any]:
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


InputType = DomainToDocuments.InputType
OutputType = DomainToDocuments.OutputType
