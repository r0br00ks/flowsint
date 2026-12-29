"""Shared technology name canonicalization and batch deduplication.

Prevents duplicate Technology nodes caused by casing differences or common aliases
across httpx (wappalyzer), WhatWeb, and DNS-based detection, e.g.:
  - Cloudflare / CloudFlare -> Cloudflare
  - LiteSpeed Cache / Litespeed Cache -> LiteSpeed Cache
  - jQuery / JQuery -> jQuery
  - All in One SEO Pack / All in One SEO / All in One SEO (AIOSEO) -> All in One SEO

Within a batch, prefers a versioned entry over an unversioned duplicate for the
same canonical technology name.
"""

import re
from typing import Any, Dict, List, Optional, Sequence

_SPACE_RE = re.compile(r"\s+")

# Lower-cased alias -> canonical display name.
TECH_ALIASES: Dict[str, str] = {
    "cloudflare": "Cloudflare",
    "cloud flare": "Cloudflare",
    "litespeed": "LiteSpeed",
    "litespeed web server": "LiteSpeed",
    "litespeed cache": "LiteSpeed Cache",
    "litespeed-cache": "LiteSpeed Cache",
    "lscache": "LiteSpeed Cache",
    "jquery": "jQuery",
    "j query": "jQuery",
    "jquery migrate": "jQuery Migrate",
    "jquery ui": "jQuery UI",
    "all in one seo": "All in One SEO",
    "all in one seo pack": "All in One SEO",
    "all in one seo (aioseo)": "All in One SEO",
    "aioseo": "All in One SEO",
    "wordpress": "WordPress",
    "woocommerce": "WooCommerce",
    "php": "PHP",
    "nginx": "Nginx",
    "apache": "Apache",
    "apache http server": "Apache",
    "mysql": "MySQL",
    "mariadb": "MariaDB",
    "postgresql": "PostgreSQL",
    "postgres": "PostgreSQL",
    "node.js": "Node.js",
    "nodejs": "Node.js",
    "next.js": "Next.js",
    "nextjs": "Next.js",
    "react": "React",
    "reactjs": "React",
    "vue": "Vue.js",
    "vue.js": "Vue.js",
    "vuejs": "Vue.js",
    "bootstrap": "Bootstrap",
    "yoast seo": "Yoast SEO",
    "yoast": "Yoast SEO",
    "google tag manager": "Google Tag Manager",
    "google analytics": "Google Analytics",
    "ga4": "Google Analytics",
    "elementor": "Elementor",
    "font awesome": "Font Awesome",
    "fontawesome": "Font Awesome",
    "openstreetmap": "OpenStreetMap",
    "open street map": "OpenStreetMap",
    "http/3": "HTTP/3",
    "http3": "HTTP/3",
    "hsts": "HSTS",
    "open graph": "Open Graph",
    "opengraph": "Open Graph",
    "open-graph-protocol": "Open Graph",
    "openssl": "OpenSSL",
    "redis": "Redis",
    "graphql": "GraphQL",
    "typescript": "TypeScript",
    "javascript": "JavaScript",
    "html5": "HTML5",
    "css3": "CSS3",
    "tailwind css": "Tailwind CSS",
    "tailwindcss": "Tailwind CSS",
    "microsoft 365": "Microsoft 365",
    "office 365": "Microsoft 365",
    "google workspace": "Google Workspace",
    "g suite": "Google Workspace",
    "gsuite": "Google Workspace",
    "amazon cloudfront": "Amazon CloudFront",
    "cloudfront": "Amazon CloudFront",
    "amazon route 53": "Amazon Route 53",
    "route 53": "Amazon Route 53",
    "amazon ses": "Amazon SES",
    "aws ses": "Amazon SES",
    "recaptcha": "reCAPTCHA",
}


def canonical_tech_name(name: str) -> str:
    """Return the canonical display name for a detected technology."""
    cleaned = _SPACE_RE.sub(" ", (name or "").strip())
    if not cleaned:
        return ""
    return TECH_ALIASES.get(cleaned.lower(), cleaned)


def canonical_version(version: Optional[str]) -> Optional[str]:
    """Normalize a technology version string (empty -> None)."""
    if version is None:
        return None
    v = _SPACE_RE.sub(" ", str(version).strip())
    return v or None


def _version_specificity(version: Optional[str]) -> tuple:
    """Rank versions so a populated, more-specific version wins over empty/shorter ones."""
    if not version:
        return (0, 0, 0, "")
    parts = re.findall(r"\d+", version)
    return (1, len(parts), len(version), version)


def dedupe_technologies(items: Sequence[Any]) -> List[Any]:
    """Deduplicate Technology-like objects by canonical name (case-insensitive).

    Within each canonical group, prefers a versioned entry over an unversioned
    duplicate, and a more specific version over a less specific one. Missing
    ``category``/``source`` fields on the winning entry are backfilled from
    duplicates in the same group.
    """
    best: Dict[str, Any] = {}
    order: List[str] = []

    for tech in items:
        raw_name = getattr(tech, "name", "") or ""
        cname = canonical_tech_name(raw_name)
        if not cname:
            continue
        cver = canonical_version(getattr(tech, "version", None))
        key = cname.lower()

        # Normalize the entry in place when mutable (Pydantic model).
        try:
            tech.name = cname
            tech.version = cver
            if hasattr(tech, "nodeLabel"):
                tech.nodeLabel = f"{cname} {cver}" if cver else cname
        except Exception:
            pass

        if key not in best:
            best[key] = tech
            order.append(key)
            continue

        cur = best[key]
        cur_score = _version_specificity(getattr(cur, "version", None))
        new_score = _version_specificity(cver)
        if new_score > cur_score:
            # Backfill metadata from the replaced entry if missing.
            for attr in ("category", "source"):
                if not getattr(tech, attr, None) and getattr(cur, attr, None):
                    try:
                        setattr(tech, attr, getattr(cur, attr))
                    except Exception:
                        pass
            best[key] = tech
        else:
            for attr in ("category", "source"):
                if not getattr(cur, attr, None) and getattr(tech, attr, None):
                    try:
                        setattr(cur, attr, getattr(tech, attr))
                    except Exception:
                        pass

    return [best[k] for k in order]
