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
* a 403 or 429, or a body that reads as a bot-challenge (``cf-chl``, "Just a moment", "Attention
  Required", "captcha", ...), is *blocked* — the site refused to answer, so it is counted in the
  summary and never reported as "no account". A 5xx or timeout is *unknown*, also never "no account".
* a hit is re-checked against a negative control: the same site is requested again with an invented
  account name (``zq`` + 14 hex chars from a hash of site+target). If the control *also* hits, the
  site's result is dropped and counted as ``uncertain-control-hit`` (the site reports "exists" for
  anything). Controls reuse the same bounded concurrency and count against the same run.
* concurrency is bounded (default 8), each site has a 10 s timeout, and the number of sites is capped
  (default 150, ``WMN_MAX_SITES`` env).
* every ``uri_check`` is validated before use: http(s) scheme only, exactly one ``{account}`` in the
  path or query, no userinfo, no IP literal or numeric shorthand host (only an ASCII dotted domain
  name), no local hostname, and only port 80/443 (or none). Entries that fail are dropped (with a
  counted warning) rather than raising, and a corrupt or wrong-shape on-disk cache is deleted and
  re-fetched once.

Stable labels: each account is keyed on ``<site name>:<username>`` lower-cased, so re-runs merge. See
RISKS (docstring) for the limits of cross-enricher dedup against Maigret/Sherlock.

RISKS
~~~~~

* **DNS rebinding is not covered.** :func:`validate_uri_check` rejects IP literals, numeric shorthand
  and local hostnames but does not resolve DNS, so a public name that currently points at a private IP
  (e.g. a host in the list whose DNS record is changed, or a rebinding service) would still be
  requested. Concrete fix: resolve the host and re-check the answer against the same
  private/loopback/link-local ranges immediately before the request. That needs an async DNS lookup in
  the request path, which ``osint_http`` (httpx) does not expose as a reusable hook, so it is left out
  rather than bolted on as an untested thread.
* **IP-literal and single-label hosts are dropped on purpose.** A WMN entry whose ``uri_check`` uses a
  raw IP address, a numeric shorthand, or a single-label host is rejected outright rather than
  range-checked, because the sites in the list are named (dotted) domains. If a future list adds a
  legitimate IP-literal or single-label entry, it will be skipped.
* **POST-only sites miss.** Only GET is issued against ``uri_check``; sites that need ``post_body`` /
  ``headers`` will not match their ``e_string`` and are reported as a miss, never a false hit.
* **Cross-tool dedupe is best-effort.** Labels are stable (``site:username``) so re-runs merge, but
  Maigret/Sherlock use a different label format, so exact cross-enricher merge is not guaranteed.
"""

import asyncio
import hashlib
import ipaddress
import json
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlsplit

import httpx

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

# Statuses we are willing to inspect as an answer. 429 is included so it can be classified as
# *blocked* (a 5xx stays out: ``osint_http`` retries it then rejects, which this module treats as
# "unknown").
CHECK_OK = (200, 201, 202, 203, 204, 206, 301, 302, 303, 307, 308, 400, 401, 402, 403, 404, 405, 406, 410, 418, 429, 451)

# Body markers that mean the site is presenting a bot/anti-automation challenge rather than answering
# whether the account exists. Matched case-insensitively against the response body.
BLOCK_MARKERS = (
    "cf-chl",
    "just a moment",
    "attention required",
    "captcha",
    "cloudflare",
    "verify you are human",
    "checking your browser",
    "enable javascript",
    "access denied",
)

# Only these explicit ports are accepted on a uri_check; any other port is rejected, so an entry
# cannot point at a service on a non-standard port.
_ALLOWED_PORTS = {80, 443}
# Hostnames that always resolve to the local machine or the local network.
_BLOCKED_SUFFIXES = (".local", ".internal", ".localdomain", ".localhost")
# A single hostname label: letters, digits and hyphens, 1-63 chars. The host must be ASCII and this
# regex rejects any numeric/hex/octal shorthand label before it reaches the resolver.
_HOST_LABEL = re.compile(r"[a-z0-9-]{1,63}\Z")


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


def validate_uri_check(uri_check: Any) -> bool:
    """True only when ``uri_check`` is a safe http(s) profile URL template on a named host.

    Rejects anything that could reach an internal or unexpected host: a non-http(s) scheme, a missing
    or misplaced ``{account}`` (it must appear exactly once, in the path or query), userinfo, any IP
    literal (IPv4 or IPv6), any numeric/hex/octal/shorthand host the C resolver would read as an
    address (``2130706433``, ``0x7f.1``, ``127.1``, ``0177.0.0.1``, ``0``, ``169.254.43518``), any
    non-ASCII host (including the Unicode dot forms U+3002/U+FF0E/U+FF61), a local hostname, or a
    non-default port. A host is accepted only as an ASCII domain name: at least one dot, each label
    ``[a-z0-9-]{1,63}`` with no leading/trailing hyphen, and a last label that is not all digits and
    does not start with ``0x``. It does **not** resolve DNS — a public name that happens to resolve to
    a private IP passes here (see the DNS-rebinding note in the RISKS docstring).
    """
    if not isinstance(uri_check, str) or not uri_check:
        return False
    if uri_check.count("{account}") != 1:
        return False
    try:
        parts = urlsplit(uri_check)
    except ValueError:
        return False
    if parts.scheme not in ("http", "https"):
        return False
    if parts.username or parts.password:
        return False
    # {account} must sit in the path or query — never the scheme, host, port or fragment.
    if "{account}" in parts.netloc or "{account}" in parts.fragment:
        return False
    if "{account}" not in parts.path and "{account}" not in parts.query:
        return False
    host = parts.hostname
    if not host:
        return False
    if not host.isascii():
        return False  # Unicode dots / digits / look-alikes are rejected outright
    host = host.lower().rstrip(".")
    if host == "localhost" or host.endswith(_BLOCKED_SUFFIXES):
        return False
    # Reject every IP literal (IPv4 or IPv6), however written, including ones the range check used to
    # pass through. WMN sites are named domains, so no valid entry needs a literal address.
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    # The remaining numeric notations (decimal, hex, octal, shorthand) are not parsed by ipaddress;
    # reject them by requiring a real dotted domain name whose last label is not a number.
    if "." not in host:
        return False
    labels = host.split(".")
    if any(not label or not _HOST_LABEL.fullmatch(label) or label.startswith("-") or label.endswith("-") for label in labels):
        return False
    tld = labels[-1]
    if tld.isdigit() or tld.startswith("0x"):
        return False
    try:
        port = parts.port
    except ValueError:
        return False
    if port is not None and port not in _ALLOWED_PORTS:
        return False
    return True


def parse_sites(raw_text: str, include_adult: bool = False) -> Tuple[List[Dict[str, Any]], int]:
    """The usable site entries and the count of dropped unsafe entries.

    Accepts a top-level list or a ``{"sites": [...]}`` object; skips ``valid=false``, the adult
    categories (unless ``include_adult``), entries with no ``uri_check``, and entries whose
    ``uri_check`` fails :func:`validate_uri_check` (counted in the returned drop count). A document
    that is not JSON, that parses to the wrong shape (no non-empty site list), or that nests too
    deeply raises ``oh.SourceError`` so the caller can treat it as a corrupt cache.
    """
    try:
        data = json.loads(raw_text)
    except (ValueError, RecursionError) as e:
        raise oh.SourceError(f"wmn-data.json is not valid JSON: {e}") from e
    if isinstance(data, dict):
        entries = data.get("sites")
    elif isinstance(data, list):
        entries = data
    else:
        entries = None
    if not isinstance(entries, list) or not entries:
        raise oh.SourceError("wmn-data.json has no site list (wrong shape or empty)")
    sites: List[Dict[str, Any]] = []
    dropped = 0
    for e in entries:
        if not isinstance(e, dict):
            continue
        if e.get("valid") is False:
            continue
        if not include_adult and is_adult(e.get("cat")):
            continue
        if not e.get("uri_check"):
            continue
        if not validate_uri_check(e["uri_check"]):
            dropped += 1
            continue
        sites.append(e)
    return sites, dropped


def delete_cache() -> None:
    """Remove the cache files (used when the cached list turns out to be corrupt)."""
    for p in _cache_files():
        try:
            p.unlink(missing_ok=True)
        except OSError:
            pass


async def load_sites(include_adult: bool = False, timeout: float = 30.0) -> Tuple[List[Dict[str, Any]], int]:
    """The parsed, URL-validated site list and its dropped-entry count.

    Served from the 7-day cache when fresh; a corrupt cache is deleted and the list re-fetched once
    (a second failure then surfaces as ``oh.SourceError``)."""
    raw = read_cache()
    if raw is not None:
        try:
            return parse_sites(raw, include_adult=include_adult)
        except oh.SourceError:
            delete_cache()  # corrupt cache: throw it away and refetch once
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


def is_blocked(status: int, body: str) -> bool:
    """True when the site refused to answer: a 403/429 or a bot-challenge body.

    Distinct from *unknown* (a 5xx/timeout, where the site is simply down) and from *not found* (a
    clean 404). A blocked site is counted in the summary, never reported as "no account".
    """
    if status in (403, 429):
        return True
    low = (body or "").lower()
    return any(marker in low for marker in BLOCK_MARKERS)


def control_account(site_name: Any, target: Any) -> str:
    """The invented account name for the negative control: ``zq`` + 14 hex chars of a hash of
    site+target. Deterministic, so re-runs request the same control name and tests can assert it."""
    digest = hashlib.sha256(f"{site_name}|{target}".encode("utf-8")).hexdigest()
    return "zq" + digest[:14]


async def check_site(site: Dict[str, Any], account: str, semaphore: asyncio.Semaphore) -> Tuple[str, Dict[str, Any], str]:
    """One site check: returns ``("hit"|"miss"|"blocked"|"unknown"|"uncertain-control-hit", site, url)``.

    403/429 or a bot-challenge body is *blocked*; a 5xx/timeout is *unknown* (the GET does not follow
    redirects, and a 3xx is *unknown* unless it is the site's own ``e_code``). A hit is re-requested
    with the negative control account; if the control also hits, the result is dropped and reported as
    *uncertain-control-hit*."""
    url = substitute(site.get("uri_check") or "", account)
    try:
        async with semaphore:
            r = await oh.get(url, timeout=SITE_TIMEOUT, ok=CHECK_OK, retries=0, follow_redirects=False)
    except (oh.SourceError, httpx.InvalidURL, httpx.HTTPError):
        # A 5xx/timeout (SourceError), a template the client refuses to parse (InvalidURL, which in
        # httpx is not a subclass of HTTPError), or any other httpx error that escaped the helper are
        # all "unknown": one bad site must not fail the run for every username.
        return ("unknown", site, url)
    body = r.text
    status = r.status_code
    if is_blocked(status, body):
        return ("blocked", site, url)
    e_code = _int(site.get("e_code"))
    if 300 <= status < 400 and status != e_code:
        return ("unknown", site, url)
    if not is_hit(status, body, site):
        return ("miss", site, url)
    # Negative control: request the same site with an invented account. If that also "exists", the
    # site is unreliable and the hit is dropped rather than recorded as a real account.
    ctrl = control_account(site.get("name"), account)
    ctrl_url = substitute(site.get("uri_check") or "", ctrl)
    try:
        async with semaphore:
            c = await oh.get(ctrl_url, timeout=SITE_TIMEOUT, ok=CHECK_OK, retries=0, follow_redirects=False)
    except (oh.SourceError, httpx.InvalidURL, httpx.HTTPError):
        return ("hit", site, url)  # control unknown/blocked: cannot disprove the hit, keep it
    if is_hit(c.status_code, c.text, site):
        return ("uncertain-control-hit", site, url)
    return ("hit", site, url)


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
        sites, dropped = await load_sites(include_adult=include_adult)
        if dropped:
            Logger.warn(self.sketch_id, {"message": f"[{self.SOURCE}] {dropped} site(s) had an unsafe uri_check (non-http(s) scheme, internal host, or a misplaced {{account}} placeholder) and were skipped."})
        max_sites = _int(self.params.get("max_sites")) or DEFAULT_MAX_SITES
        sites = sites[:max_sites]
        concurrency = _int(self.params.get("concurrency")) or DEFAULT_CONCURRENCY
        semaphore = asyncio.Semaphore(max(1, concurrency))
        results = await asyncio.gather(*(check_site(s, u, semaphore) for s in sites))
        hits: List[Dict[str, Any]] = []
        unknown = 0
        blocked = 0
        uncertain = 0
        for status, site, url in results:
            if status == "hit":
                hits.append({"site": site, "url": url, "username": u})
            elif status == "unknown":
                unknown += 1
            elif status == "blocked":
                blocked += 1
            elif status == "uncertain-control-hit":
                uncertain += 1
        if unknown:
            Logger.warn(self.sketch_id, {"message": f"[{self.SOURCE}] {unknown} site(s) answered unknown for {u} (server error, timeout, or a redirect we did not follow); those are not counted as 'no account'."})
        if blocked:
            Logger.warn(self.sketch_id, {"message": f"[{self.SOURCE}] {blocked} site(s) blocked {u} (403/429 or a bot-challenge); those are not counted as 'no account'."})
        if uncertain:
            Logger.warn(self.sketch_id, {"message": f"[{self.SOURCE}] {uncertain} hit(s) for {u} were dropped as uncertain-control-hit (the invented control account also 'exists', so the site is unreliable)."})
        return {"hits": hits, "unknown": unknown, "blocked": blocked, "uncertain": uncertain}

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
