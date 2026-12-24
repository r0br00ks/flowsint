"""Username -> accounts found across the web via the WhatsMyName site list (active).

WhatsMyName (https://github.com/WebBreacher/WhatsMyName) maintains ``wmn-data.json``: hundreds of
sites, each with a ``uri_check`` template (the profile URL with ``{account}`` where the username goes)
and the match rules ``e_code`` / ``e_string`` (must be present to count as a hit) and ``m_code`` /
``m_string`` (must be absent). This enricher loads that list, checks a bounded number of sites in
parallel, and emits a SocialAccount for every site where the target username exists.

ACTIVE: it sends the target username to third-party sites, so it runs only when the ``authorized``
parameter is set to ``yes`` (the same gate as the nmap / security-header enrichers).

Behaviour rules:

* source of truth is fetched once and cached on disk for 7 days (cache dir from ``WMN_CACHE_DIR``,
  default ``<tmp>/flowsint-wmn-cache``), so re-runs do not re-download a few MB every time.
* the list is parsed defensively (top-level list or ``{"sites": [...]}``), entries with
  ``valid=false`` or an NSFW category (``adult`` / ``xxx-porn`` / ``xx NSFW xx``) are skipped by default.
* a site is a hit *only* when the response status equals ``e_code`` AND ``e_string`` (if present) is
  in the body AND ``m_string`` (if present) is NOT in the body. ``m_code`` is carried but not part of
  the hit test (the status match against ``e_code`` already covers the miss case).
* a 429, 5xx or timeout is *unknown*, never a hit, and never reported as "no account".
* concurrency is bounded (default 8), each site has a 10 s timeout, and the number of sites is capped
  (default 150, ``WMN_MAX_SITES`` env).

Stable labels: each account is keyed on ``<site name>:<username>`` lower-cased, so re-runs merge. See
RISKS (docstring) for the limits of cross-enricher dedup against Maigret/Sherlock.
"""

import asyncio
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlsplit

from flowsint_core.core.logger import Logger
from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import ActiveEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.social_account import SocialAccount
from flowsint_types.username import Username

WMN_DATA_URL = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
# The list is a few MB; raise the per-call size cap only for this one URL (the helper default stays 5 MB).
WMN_MAX_BYTES = 20 * 1024 * 1024
CACHE_TTL = 7 * 24 * 3600  # 7 days, seconds
DEFAULT_MAX_SITES = 150
DEFAULT_CONCURRENCY = 8
SITE_TIMEOUT = 10.0

# Categories skipped by default. WhatsMyName's real NSFW category is "xx NSFW xx"; "adult" and
# "xxx-porn" are kept too so the filter survives a schema rename and matches the requested wording.
ADULT_CATS = {"adult", "xxx-porn", "xx nsfw xx"}

# Statuses we are willing to inspect as an answer. 429/5xx are deliberately left out: ``osint_http``
# retries them and then rejects, which this module treats as "unknown".
CHECK_OK = (200, 201, 202, 203, 204, 206, 301, 302, 303, 307, 308, 400, 401, 402, 403, 404, 405, 406, 410, 418, 451)


def _int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def cache_dir() -> Path:
    """The on-disk cache directory (``WMN_CACHE_DIR`` env, default under the system temp dir)."""
    return Path(os.environ.get("WMN_CACHE_DIR") or Path(tempfile.gettempdir()) / "flowsint-wmn-cache")


def _cache_files() -> Tuple[Path, Path]:
    d = cache_dir()
    return d / "wmn-data.json", d / "wmn-data.json.fetched"


def read_cache(now: Optional[float] = None) -> Optional[str]:
    """The cached list as text, or None when absent or older than ``CACHE_TTL``."""
    data_path, ts_path = _cache_files()
    try:
        if not data_path.exists() or not ts_path.exists():
            return None
        ts = float(ts_path.read_text().strip())
    except (OSError, ValueError):
        return None
    if (now if now is not None else time.time()) - ts > CACHE_TTL:
        return None
    try:
        return data_path.read_text()
    except OSError:
        return None


def write_cache(text: str) -> None:
    """Best-effort cache write; a failure to write never fails the check."""
    data_path, ts_path = _cache_files()
    try:
        data_path.parent.mkdir(parents=True, exist_ok=True)
        data_path.write_text(text)
        ts_path.write_text(str(time.time()))
    except OSError:
        pass


def is_adult(category: Any) -> bool:
    return str(category or "").strip().lower() in ADULT_CATS


def parse_sites(raw_text: str, include_adult: bool = False) -> List[Dict[str, Any]]:
    """The usable site entries from the raw wmn-data.json text.

    Accepts a top-level list or a ``{"sites": [...]}`` object; skips ``valid=false``, the adult
    categories (unless ``include_adult``) and entries with no ``uri_check``.
    """
    try:
        data = json.loads(raw_text)
    except ValueError as e:
        raise oh.SourceError(f"wmn-data.json is not valid JSON: {e}") from e
    if isinstance(data, dict):
        entries = data.get("sites")
    elif isinstance(data, list):
        entries = data
    else:
        entries = None
    if not isinstance(entries, list):
        entries = []
    sites: List[Dict[str, Any]] = []
    for e in entries:
        if not isinstance(e, dict):
            continue
        if e.get("valid") is False:
            continue
        if not include_adult and is_adult(e.get("cat")):
            continue
        if not e.get("uri_check"):
            continue
        sites.append(e)
    return sites


async def load_sites(include_adult: bool = False, timeout: float = 30.0) -> List[Dict[str, Any]]:
    """The parsed site list, from the 7-day cache when fresh, otherwise fetched once."""
    raw = read_cache()
    if raw is None:
        r = await oh.get(WMN_DATA_URL, timeout=timeout, max_bytes=WMN_MAX_BYTES, follow_redirects=False)
        raw = r.text
        write_cache(raw)
    return parse_sites(raw, include_adult=include_adult)


def substitute(uri_check: str, account: str) -> str:
    """The concrete profile URL: ``{account}`` replaced with the URL-encoded username."""
    return uri_check.replace("{account}", quote(account, safe=""))


def is_hit(status: int, body: str, site: Dict[str, Any]) -> bool:
    """The hit test: status equals ``e_code`` AND ``e_string`` (if any) is in the body AND ``m_string``
    (if any) is absent. ``m_code`` is intentionally not part of this test (see module docstring)."""
    e_code = _int(site.get("e_code"))
    if e_code is None or status != e_code:
        return False
    e_string = site.get("e_string")
    if e_string and e_string not in body:
        return False
    m_string = site.get("m_string")
    if m_string and m_string in body:
        return False
    return True


async def check_site(site: Dict[str, Any], account: str, semaphore: asyncio.Semaphore) -> Tuple[str, Dict[str, Any], str]:
    """One site check: returns ``("hit"|"miss"|"unknown", site, url)``. 429/5xx/timeout are unknown."""
    url = substitute(site.get("uri_check") or "", account)
    try:
        async with semaphore:
            r = await oh.get(url, timeout=SITE_TIMEOUT, ok=CHECK_OK, retries=0)
    except oh.SourceError:
        return ("unknown", site, url)
    body = r.text
    return ("hit" if is_hit(r.status_code, body, site) else "miss", site, url)


@flowsint_enricher
class UsernameToWmnSites(ActiveEnricher):
    """[WhatsMyName] Checks whether a username exists on hundreds of sites from the WhatsMyName list and emits an account for each hit. ACTIVE: it sends the target username to third-party sites, so it only runs when authorized is set to yes."""

    InputType = Username
    OutputType = SocialAccount
    RELATIONSHIP = "HAS_SOCIAL_ACCOUNT"
    SOURCE = "WhatsMyName"

    @classmethod
    def name(cls) -> str:
        return "username_to_wmn_sites"

    @classmethod
    def category(cls) -> str:
        return "Username"

    @classmethod
    def key(cls) -> str:
        return "value"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return [
            cls.authorized_param(),
            {
                "name": "max_sites",
                "type": "string",
                "description": "Cap on the number of sites checked. The WMN_MAX_SITES env var overrides the default.",
                "required": False,
                "default": oh.env("WMN_MAX_SITES", str(DEFAULT_MAX_SITES)),
            },
            {
                "name": "concurrency",
                "type": "string",
                "description": "How many sites are checked at once.",
                "required": False,
                "default": str(DEFAULT_CONCURRENCY),
            },
            {
                "name": "include_adult",
                "type": "select",
                "description": "Also check sites in the adult/xxx-porn categories (off by default).",
                "required": False,
                "default": "no",
                "options": [{"label": "No", "value": "no"}, {"label": "Yes", "value": "yes"}],
            },
        ]

    def label_of(self, item) -> str:
        return str(item.value)

    async def fetch(self, item) -> Dict[str, Any]:
        self.require_authorized()
        u = str(getattr(item, "value", "") or "").lstrip("@").strip()
        if not u:
            return {"hits": [], "unknown": 0}
        include_adult = str(self.params.get("include_adult") or "no") == "yes"
        sites = await load_sites(include_adult=include_adult)
        max_sites = _int(self.params.get("max_sites")) or DEFAULT_MAX_SITES
        sites = sites[:max_sites]
        concurrency = _int(self.params.get("concurrency")) or DEFAULT_CONCURRENCY
        semaphore = asyncio.Semaphore(max(1, concurrency))
        results = await asyncio.gather(*(check_site(s, u, semaphore) for s in sites))
        hits: List[Dict[str, Any]] = []
        unknown = 0
        for status, site, url in results:
            if status == "hit":
                hits.append({"site": site, "url": url, "username": u})
            elif status == "unknown":
                unknown += 1
        if unknown:
            Logger.warn(self.sketch_id, {"message": f"[{self.SOURCE}] {unknown} site(s) answered unknown for {u} (rate-limited or failed); those are not counted as 'no account'."})
        return {"hits": hits, "unknown": unknown}

    def build(self, item, data: Dict[str, Any]) -> List[SocialAccount]:
        out: List[SocialAccount] = []
        for h in data.get("hits") or []:
            site = h["site"]
            name = str(site.get("name") or "").strip()
            if not name:
                continue
            out.append(
                SocialAccount(
                    nodeLabel=f"{name}:{h['username']}".lower(),
                    username=Username(value=h["username"]),
                    platform=name,
                    profile_url=h["url"],
                    confidence="exists",
                    site_host=urlsplit(h["url"]).hostname,
                    site_category=site.get("cat"),
                )
            )
        return out


InputType = UsernameToWmnSites.InputType
OutputType = UsernameToWmnSites.OutputType
