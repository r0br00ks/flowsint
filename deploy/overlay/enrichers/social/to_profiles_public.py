"""Username -> public social / account profiles on a fixed set of keyless public JSON APIs.

For each platform a small, self-contained async function issues one GET against that service's public
API, maps the fields we care about (name, bio, location, created_at, followers, plus a few
platform-specific extras) onto a SocialAccount, and returns it. One platform raising never hides the
others: ``fetch`` runs each handler under its own try/except and logs an "unknown" warning while the
rest keep producing nodes.

Design rules (followed deliberately, not by accident):

* keyless: every call is a plain GET to a public JSON endpoint. GitHub sends ``GITHUB_TOKEN`` only when
  it is already set on the container (the same ``osint_http.env("GITHUB_TOKEN")`` the email-to-GitHub
  enricher reads); it is sent as a Bearer header and never logged. No other platform takes a key.
* strictly validated: the username must pass a per-platform allow-list regex before it is used to build
  a URL, and a common guard rejects any username with ``/ : @``, whitespace or an over-long value. Only
  after that is the value URL-encoded into the request.
* no redirect leakage: every request is made with ``follow_redirects=False``, so a redirect can never
  forward the Bearer token to another host.
* statuses are distinguished: a 404 (or an empty / null "not found" answer) means there is genuinely no
  such account; a 429, 5xx, timeout or a malformed body means the outcome is *unknown* and is never
  reported as "no account". Only a parsed, positive profile becomes a node.
* one RateLimiter per host, so the whole worker process never hammers one API.
* stable labels: nodeLabel is ``<platform>:<username>`` lower-cased, so re-runs merge, and Keybase's
  ``proofs_summary`` linked accounts (whose ``proof_type`` slugs are already lower-case) collide
  correctly with a directly-found profile of the same platform instead of creating a duplicate.

Keybase's ``proofs_summary`` field lists accounts the user has cryptographically *proven* they own on
other services; those are emitted as linked accounts carrying ``confidence="proven"`` (a directly-found
profile is ``confidence="exists"``).
"""

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from flowsint_core.core.logger import Logger
from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.social_account import SocialAccount
from flowsint_types.username import Username

# A username longer than this is refused for every platform (the per-platform regexes cap it tighter).
COMMON_MAX = 80
# Characters that must never reach a URL: slashes, colons, at-sign and any whitespace.
_FORBIDDEN = set("/:@\\")

# Per-platform allow-list. Only characters the service itself permits in a username are accepted, and
# the length is capped to the service's real limit. Anything else (path injection, unicode look-alikes,
# ``..``, ``%2f``, NUL) fails the regex and the platform is skipped without a request.
PATTERNS: Dict[str, "re.Pattern[str]"] = {
    "github": re.compile(r"^[A-Za-z0-9-]{1,39}$"),
    "gitlab": re.compile(r"^[A-Za-z0-9._-]{1,255}$"),
    "keybase": re.compile(r"^[A-Za-z0-9_]{1,32}$"),
    "bluesky": re.compile(r"^[A-Za-z0-9._-]{1,64}$"),
    "mastodon": re.compile(r"^[A-Za-z0-9_]{1,30}$"),
    "hackernews": re.compile(r"^[A-Za-z0-9_-]{1,15}$"),
    "lichess": re.compile(r"^[A-Za-z0-9_-]{1,30}$"),
    "chesscom": re.compile(r"^[A-Za-z0-9_-]{1,30}$"),
    "devto": re.compile(r"^[A-Za-z0-9_-]{1,30}$"),
    "dockerhub": re.compile(r"^[A-Za-z0-9_.-]{1,30}$"),
    "lobsters": re.compile(r"^[A-Za-z0-9_-]{1,30}$"),
}

# One RateLimiter per host, shared by the whole process.
RATE = {key: oh.RateLimiter(1.0) for key in PATTERNS}


class _NotFound(Exception):
    """The platform answered and there is no such account. Skip silently."""


class _Unknown(Exception):
    """The platform could not tell us (rate-limited, server error, timeout, malformed body). Log, don't claim absence."""


def validate_username(platform: str, username: str) -> bool:
    """True only when ``username`` is safe to send to ``platform``.

    Enforces the common constraints (non-empty, not over ``COMMON_MAX``, no ``/ : @`` or whitespace)
    and then the platform's own allow-list regex. Used before any URL is built.
    """
    pattern = PATTERNS.get(platform)
    if not pattern or not username:
        return False
    if len(username) > COMMON_MAX:
        return False
    if any(c in _FORBIDDEN or c.isspace() for c in username):
        return False
    return bool(pattern.fullmatch(username))


def _int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _iso(value: Any) -> Optional[str]:
    """Normalise a created/joined timestamp to an ISO-8601 string. Strings pass through; unix seconds
    (or milliseconds, detected by magnitude) are converted to UTC."""
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)):
        try:
            secs = value / 1000.0 if value > 1e12 else value
            return datetime.fromtimestamp(secs, tz=timezone.utc).isoformat()
        except (ValueError, OverflowError, OSError):
            return None
    return None


def _profile(platform: str, username: str, **fields: Any) -> Dict[str, Any]:
    """One profile dict with the defaults the build() step expects."""
    p: Dict[str, Any] = {
        "platform": platform,
        "username": username,
        "url": None,
        "display_name": None,
        "bio": None,
        "location": None,
        "created_at": None,
        "followers": None,
        "confidence": "exists",
    }
    p.update({k: v for k, v in fields.items() if v is not None})
    return p


async def _get(url: str, params: Optional[Dict[str, Any]] = None, headers: Optional[Dict[str, str]] = None, timeout: float = 10.0, ok: Tuple[int, ...] = (200, 404)) -> Any:
    """One GET with ``follow_redirects=False``. Returns the response for a status in ``ok``; a 429, 5xx
    or timeout (which ``osint_http`` retries then rejects) becomes ``_Unknown``."""
    try:
        return await oh.get(url, params=params, headers=headers, timeout=timeout, ok=ok, follow_redirects=False)
    except oh.SourceError as e:
        raise _Unknown(str(e)) from e


def _parse(r: Any) -> Any:
    try:
        return r.json()
    except ValueError as e:
        raise _Unknown(f"not JSON: {str(r.text)[:80]!r}") from e


async def _json_get(url: str, params: Optional[Dict[str, Any]] = None, headers: Optional[Dict[str, str]] = None, timeout: float = 10.0) -> Any:
    """GET a JSON endpoint; a 404 is "not found", a malformed body is "unknown"."""
    r = await _get(url, params=params, headers=headers, timeout=timeout)
    if r.status_code == 404:
        raise _NotFound()
    return _parse(r)


async def _github(u: str) -> List[Dict[str, Any]]:
    token = oh.env("GITHUB_TOKEN")
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    d = await _json_get("https://api.github.com/users/" + quote(u, safe=""), headers=headers)
    login = str(d.get("login") or u)
    return [_profile(
        "github", login, url=d.get("html_url"),
        display_name=d.get("name"), bio=d.get("bio"), location=d.get("location"),
        created_at=d.get("created_at"), followers=_int(d.get("followers")),
        extra={"company": d.get("company"), "blog": d.get("blog"), "public_repos": _int(d.get("public_repos"))},
    )]


async def _gitlab(u: str) -> List[Dict[str, Any]]:
    d = await _json_get("https://gitlab.com/api/v4/users", params={"username": u})
    if not isinstance(d, list) or not d:
        raise _NotFound()
    u0 = d[0] if isinstance(d[0], dict) else {}
    return [_profile(
        "gitlab", str(u0.get("username") or u), url=u0.get("web_url"),
        display_name=u0.get("name"), bio=u0.get("bio"), location=u0.get("location"),
        created_at=u0.get("created_at"), followers=_int(u0.get("followers")),
    )]


async def _keybase(u: str) -> List[Dict[str, Any]]:
    d = await _json_get("https://keybase.io/_/api/1.0/user/lookup.json", params={"usernames": u, "fields": "basics,profile,proofs_summary"})
    them = d.get("them") if isinstance(d, dict) else None
    if not isinstance(them, list) or not them:
        raise _NotFound()
    t = them[0] if isinstance(them[0], dict) else {}
    basics = t.get("basics") or {}
    profile = t.get("profile") or {}
    kb_user = str(basics.get("username") or u)
    out = [_profile(
        "keybase", kb_user, url=f"https://keybase.io/{kb_user}",
        display_name=basics.get("full_name") or kb_user,
        bio=profile.get("bio"), location=profile.get("location"),
        followers=_int(profile.get("followers_count")),
    )]
    for p in (t.get("proofs_summary") or {}).get("all") or []:
        if not isinstance(p, dict):
            continue
        ptype = str(p.get("proof_type") or "").strip()
        nametag = str(p.get("nametag") or "").strip()
        if not ptype or not nametag:
            continue
        out.append(_profile(
            ptype, nametag, url=p.get("service_url") or p.get("proof_url"),
            confidence="proven", rel="HAS_PROVEN_ACCOUNT",
        ))
    return out


async def _bluesky(u: str) -> List[Dict[str, Any]]:
    r = await _get("https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile", params={"actor": u}, ok=(200, 400, 404))
    if r.status_code != 200:
        raise _NotFound()
    d = _parse(r)
    handle = str(d.get("handle") or u)
    return [_profile(
        "bluesky", handle, url=f"https://bsky.app/profile/{handle}",
        display_name=d.get("displayName"), bio=d.get("description"),
        created_at=d.get("createdAt"), followers=_int(d.get("followersCount")),
    )]


async def _mastodon(u: str) -> List[Dict[str, Any]]:
    d = await _json_get("https://mastodon.social/api/v1/accounts/lookup", params={"acct": u})
    if not isinstance(d, dict):
        raise _Unknown("Mastodon answered something that is not an account object")
    return [_profile(
        "mastodon", str(d.get("username") or d.get("acct") or u), url=d.get("url"),
        display_name=d.get("display_name"), bio=d.get("note"),
        created_at=d.get("created_at"), followers=_int(d.get("followers_count")),
    )]


async def _hackernews(u: str) -> List[Dict[str, Any]]:
    d = await _json_get("https://hacker-news.firebaseio.com/v0/user/" + quote(u, safe="") + ".json")
    if d is None:  # HN answers 200 with a null body when the user does not exist
        raise _NotFound()
    return [_profile(
        "hackernews", str(d.get("id") or u), url=f"https://news.ycombinator.com/user?id={quote(u, safe='')}",
        bio=d.get("about"), created_at=_iso(d.get("created")),
        extra={"karma": _int(d.get("karma"))},
    )]


async def _lichess(u: str) -> List[Dict[str, Any]]:
    d = await _json_get("https://lichess.org/api/user/" + quote(u, safe=""))
    if not isinstance(d, dict):
        raise _Unknown("Lichess answered something that is not a user object")
    username = str(d.get("username") or d.get("id") or u)
    profile = d.get("profile") or {}
    return [_profile(
        "lichess", username, url=f"https://lichess.org/@/{quote(username, safe='')}",
        display_name=profile.get("realName") or username, bio=profile.get("bio"),
        location=profile.get("location"), created_at=_iso(d.get("createdAt")),
        followers=_int(d.get("nbFollowers")),
    )]


async def _chesscom(u: str) -> List[Dict[str, Any]]:
    d = await _json_get("https://api.chess.com/pub/player/" + quote(u, safe=""))
    if not isinstance(d, dict):
        raise _Unknown("Chess.com answered something that is not a player object")
    username = str(d.get("username") or u)
    return [_profile(
        "chesscom", username, url=d.get("url") or f"https://www.chess.com/member/{username}",
        display_name=d.get("name"), location=d.get("location"),
        created_at=_iso(d.get("joined")), followers=_int(d.get("followers")),
    )]


async def _devto(u: str) -> List[Dict[str, Any]]:
    d = await _json_get("https://dev.to/api/users/by_username", params={"url": u})
    if not isinstance(d, dict):
        raise _Unknown("DEV answered something that is not a user object")
    username = str(d.get("username") or u)
    return [_profile(
        "devto", username, url=f"https://dev.to/{username}",
        display_name=d.get("name"), bio=d.get("summary"), location=d.get("location"),
        created_at=d.get("joined_at"),
        extra={"github_username": d.get("github_username"), "twitter_username": d.get("twitter_username"), "website_url": d.get("website_url")},
    )]


async def _dockerhub(u: str) -> List[Dict[str, Any]]:
    d = await _json_get("https://hub.docker.com/v2/users/" + quote(u, safe="") + "/")
    if not isinstance(d, dict):
        raise _Unknown("Docker Hub answered something that is not a user object")
    username = str(d.get("username") or u)
    return [_profile(
        "dockerhub", username, url=d.get("profile_url") or f"https://hub.docker.com/u/{username}",
        display_name=d.get("full_name"), bio=d.get("bio"), location=d.get("location"),
        created_at=d.get("date_joined"), extra={"company": d.get("company")},
    )]


async def _lobsters(u: str) -> List[Dict[str, Any]]:
    d = await _json_get("https://lobste.rs/~" + quote(u, safe="") + ".json")
    if not isinstance(d, dict):
        raise _Unknown("Lobsters answered something that is not a user object")
    username = str(d.get("username") or u)
    return [_profile(
        "lobsters", username, url=f"https://lobste.rs/~{username}",
        bio=d.get("about"), created_at=d.get("created_at"), extra={"karma": _int(d.get("karma"))},
    )]


# Order here is the order the platforms are asked. One failing platform never hides the others.
PLATFORMS: List[Tuple[str, Any]] = [
    ("github", _github),
    ("gitlab", _gitlab),
    ("keybase", _keybase),
    ("bluesky", _bluesky),
    ("mastodon", _mastodon),
    ("hackernews", _hackernews),
    ("lichess", _lichess),
    ("chesscom", _chesscom),
    ("devto", _devto),
    ("dockerhub", _dockerhub),
    ("lobsters", _lobsters),
]


@flowsint_enricher
class UsernameToProfilesPublic(FetchEnricher):
    """[public profiles] Finds a username's public accounts on GitHub, GitLab, Keybase (with its proven linked accounts), Bluesky, Mastodon, Hacker News, Lichess, Chess.com, DEV, Docker Hub and Lobsters, from each service's keyless public JSON API. Not active: it only queries the services' own APIs, never the target."""

    InputType = Username
    OutputType = SocialAccount
    RELATIONSHIP = "HAS_SOCIAL_ACCOUNT"
    SOURCE = "public profiles"

    @classmethod
    def name(cls) -> str:
        return "username_to_profiles_public"

    @classmethod
    def category(cls) -> str:
        return "Username"

    @classmethod
    def key(cls) -> str:
        return "value"

    def label_of(self, item) -> str:
        return str(item.value)

    async def fetch(self, item) -> Dict[str, Any]:
        u = str(getattr(item, "value", "") or "").lstrip("@").strip()
        profiles: List[Dict[str, Any]] = []
        if not u:
            return {"profiles": profiles}
        for key, fn in PLATFORMS:
            if not validate_username(key, u):
                continue  # this service cannot host such a username; skip without a request
            try:
                await RATE[key].wait()
                profiles.extend(await fn(u))
            except _NotFound:
                continue
            except _Unknown as e:
                Logger.warn(self.sketch_id, {"message": f"[{self.SOURCE}] {key} unknown for {u}: {e}"})
            except Exception as e:  # one platform failing must not hide the others
                Logger.warn(self.sketch_id, {"message": f"[{self.SOURCE}] {key} failed for {u}: {e}"})
        return {"profiles": profiles}

    def build(self, item, data: Dict[str, Any]) -> List[Any]:
        out: List[Any] = []
        for p in data.get("profiles") or []:
            kwargs: Dict[str, Any] = {
                "nodeLabel": f"{p['platform']}:{p['username']}".lower(),
                "username": Username(value=p.get("username") or ""),
                "platform": p.get("platform"),
                "profile_url": p.get("url"),
                "display_name": p.get("display_name"),
                "bio": p.get("bio"),
                "location": p.get("location"),
                "created_at": p.get("created_at"),
                "followers_count": p.get("followers"),
                "confidence": p.get("confidence", "exists"),
            }
            kwargs.update(p.get("extra") or {})
            out.append((SocialAccount(**kwargs), p.get("rel", self.RELATIONSHIP)))
        return out


InputType = UsernameToProfilesPublic.InputType
OutputType = UsernameToProfilesPublic.OutputType
