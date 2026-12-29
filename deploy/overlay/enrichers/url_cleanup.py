"""Shared URL canonicalization, junk-URL filtering, and Phrase text cleanup.

Keeps discovered Website/URL nodes free of WordPress/framework noise (AJAX endpoints,
feeds, sitemaps, favicons, static assets, date archives) and deduplicates scheme
(http vs https), www vs apex, and trailing-slash variants.
"""

import re
from typing import Dict, Iterable, List
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

# Query parameters that represent non-investigative dynamic endpoints or templates.
_JUNK_QUERY_SUBSTRINGS = (
    "wc-ajax=",
    "s={search_term_string}",
    "s=%7bsearch_term_string%7d",
    "replytocom=",
    "add-to-cart=",
    "doing_wp_cron=",
)

# File extensions for static assets that should not become Website/URL nodes.
STATIC_ASSET_EXTENSIONS = (
    ".css",
    ".js",
    ".mjs",
    ".map",
    ".svg",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".avif",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".otf",
    ".xsl",
)

# Path fragments/suffixes that are boilerplate feeds or plumbing.
_JUNK_PATH_RE = re.compile(
    r"(?:"
    r"/feed(?:/|$)"
    r"|/comments/feed(?:/|$)"
    r"|/trackback(?:/|$)"
    r"|/default-sitemap\.xsl$"
    r"|/favicon\.ico$"
    r"|/apple-touch-icon[^/]*\.png$"
    r"|/xmlrpc\.php$"
    r"|/wp-json/oembed(?:/|$)"
    r")",
    re.I,
)

# WordPress/blog date archive pages: /2024/05/ or /2024/05/12/
_DATE_ARCHIVE_RE = re.compile(r"^/\d{4}/\d{2}(?:/\d{2})?/?$")


def canonicalize_url(url: str) -> str:
    """Normalize a URL's scheme, hostname, default port, fragment, and trailing slash."""
    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw
    if not parts.scheme or not parts.netloc:
        return raw
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if not host:
        return raw
    try:
        port = parts.port
    except ValueError:
        port = None
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    if ":" in host and not host.startswith("["):
        netloc = f"[{host}]:{port}" if port else f"[{host}]"
    else:
        netloc = f"{host}:{port}" if port else host

    path = parts.path or "/"
    if path != "/":
        path = path.rstrip("/") or "/"

    # Normalize query parameter ordering (drop empty-value? no, preserve key=val).
    query = parts.query
    if query:
        try:
            qpairs = parse_qsl(query, keep_blank_values=True)
            query = urlencode(sorted(qpairs))
        except Exception:
            pass

    return urlunsplit((scheme, netloc, path, query, ""))


def url_dedup_key(url: str) -> str:
    """Key that collapses http vs https, www vs apex, and trailing-slash variants."""
    canon = canonicalize_url(url)
    if not canon:
        return ""
    try:
        parts = urlsplit(canon)
    except ValueError:
        return canon.lower()
    host = (parts.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    path = parts.path or "/"
    if path != "/":
        path = path.rstrip("/") or "/"
    return f"{host}{path}?{parts.query}" if parts.query else f"{host}{path}"


def _url_preference_score(canon_url: str) -> tuple:
    """Prefer https over http, and apex over www when deduplicating identical paths."""
    try:
        parts = urlsplit(canon_url)
    except ValueError:
        return (0, 0)
    is_https = 1 if parts.scheme == "https" else 0
    is_apex = 1 if not (parts.hostname or "").lower().startswith("www.") else 0
    return (is_https, is_apex)


def is_junk_url(url: str) -> bool:
    """Return True if a URL is non-investigative noise (AJAX, feed, static asset, archive)."""
    raw = (url or "").strip()
    if not raw:
        return True
    low = raw.lower()
    if not (low.startswith("http://") or low.startswith("https://")):
        return True
    try:
        parts = urlsplit(raw)
    except ValueError:
        return True

    query_low = (parts.query or "").lower()
    for bad in _JUNK_QUERY_SUBSTRINGS:
        if bad in query_low:
            return True

    path = parts.path or "/"
    path_low = path.lower()

    if _JUNK_PATH_RE.search(path_low):
        return True

    # Static assets anywhere, including /wp-content/uploads/*.css|js|svg|png|jpg...
    if path_low.endswith(STATIC_ASSET_EXTENSIONS):
        return True

    if _DATE_ARCHIVE_RE.match(path):
        return True

    return False


def dedupe_urls(urls: Iterable[str], drop_junk: bool = True) -> List[str]:
    """Canonicalize, optionally filter junk, and deduplicate a sequence of URLs."""
    best: Dict[str, str] = {}
    order: List[str] = []

    for u in urls:
        if drop_junk and is_junk_url(u):
            continue
        canon = canonicalize_url(u)
        if not canon:
            continue
        key = url_dedup_key(canon)
        if key not in best:
            best[key] = canon
            order.append(key)
        elif _url_preference_score(canon) > _url_preference_score(best[key]):
            best[key] = canon

    return [best[k] for k in order]


def clean_phrase_text(text: str, max_len: int = 4000) -> str:
    """Strip and collapse excessive whitespace/blank lines from extracted page text.

    Turns blocks like ``"\\n\\n\\nHome - TECHBROOKS\\n\\n\\n"`` into ``"Home - TECHBROOKS"``.
    """
    if not text:
        return ""
    normalized = str(text).replace("\r\n", "\n").replace("\r", "\n")
    lines = []
    for line in normalized.split("\n"):
        collapsed = re.sub(r"[ \t\f\v]+", " ", line).strip()
        if collapsed:
            lines.append(collapsed)
    result = "\n".join(lines).strip()
    if max_len and len(result) > max_len:
        result = result[:max_len].rstrip()
    return result
