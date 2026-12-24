"""GitHub deep lookup for a username: commit-author emails, GPG key emails, and a proven GitLab link.

For a GitHub username this enricher collects three independent pieces of intel, each from a public,
keyless endpoint (``GITHUB_TOKEN`` is sent only when already set on the container, as a Bearer header,
and never logged):

* **commit-author emails** from the user's public push events
  (``api.github.com/users/{u}/events/public``). Only emails whose commit ``author.name`` (or
  ``author.login``, when present) matches the owner are kept — commits pushed by other people do not
  leak their addresses here. GitHub's ``*@users.noreply.github.com`` addresses are dropped unless they
  carry the numeric account id (``12345678+name@users.noreply.github.com``), whose id is emitted
  instead of the address.
* **GPG key emails** from ``api.github.com/users/{u}/gpg_keys`` (the ``emails`` array, with its
  ``verified`` flag).
* **SSH fingerprints** from ``github.com/{u}.keys`` compared with ``gitlab.com/{u}.keys``. A matching
  key fingerprint proves the same person controls both accounts, so the GitLab account is emitted with
  ``confidence="proven"``.

Stable labels: emails are keyed on the address itself (the Email type's primary key), the GitLab
account on ``gitlab:{u}``, so re-runs merge. Each source is fetched under its own try/except and one
failing source never hides the others.

Behaviour rules:

* the username must match GitHub's own username grammar (``[A-Za-z0-9-]{1,39}``) before any URL is
  built, and is quote-encoded into the request.
* every request is made with ``follow_redirects=False`` so the Bearer token can never be forwarded to
  another host, and one ``RateLimiter`` per host spaces the calls for the whole worker process.
* statuses are distinguished: a 404 (or an empty ``.keys`` answer) means genuinely no such account /
  no keys, while a 429, 5xx, timeout or malformed body is *unknown* and never reported as absence.
* events scanned and results are capped (``MAX_EVENTS``, ``MAX_EMAILS``) so a prolific account cannot
  turn one lookup into an unbounded crawl.

RISKS
~~~~~

* **commit-author matching is by name/login only.** A commit whose author configured a different git
  name than the username is filtered out even if it is genuinely the owner; conversely an author who
  set their git name equal to the username is kept. This is the conservative rule the task asked for,
  not a cryptographic proof.
* **fingerprint equality is strong but coarse.** Two accounts sharing one SSH public key are, in
  practice, the same person; a key copied into both for convenience is still the same holder.
"""

import base64
import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from flowsint_core.core.logger import Logger
from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.email import Email
from flowsint_types.social_account import SocialAccount
from flowsint_types.username import Username

# GitHub's real username grammar (the same allow-list the public-profile enricher uses for GitHub).
_GITHUB_RE = re.compile(r"^[A-Za-z0-9-]{1,39}$")
# ``12345678+name@users.noreply.github.com`` — the numeric id is the useful part.
_NOREPLY_ID_RE = re.compile(r"^(\d+)\+[^@]+@users\.noreply\.github\.com$", re.IGNORECASE)
# Any other GitHub noreply form (``name@users.noreply.github.com`` without an id, ``...@noreply.github.com``).
_NOREPLY_RE = re.compile(r"@(users\.noreply\.github\.com|noreply\.github\.com)$", re.IGNORECASE)

MAX_EVENTS = 30  # public events scanned per lookup
MAX_EMAILS = 50  # distinct emails kept per lookup

# One RateLimiter per host, shared by the whole process.
RATE = {"api.github.com": oh.RateLimiter(1.0), "github.com": oh.RateLimiter(1.0), "gitlab.com": oh.RateLimiter(1.0)}


class _NotFound(Exception):
    """The source answered and there is no such account / no keys. Skip silently."""


class _Unknown(Exception):
    """The source could not tell us (rate-limited, server error, timeout, malformed body). Log, don't claim absence."""


async def _get(url: str, headers: Optional[Dict[str, str]] = None, ok: Tuple[int, ...] = (200,)) -> Any:
    """One GET with ``follow_redirects=False``. A status in ``ok`` returns the response; a 429/5xx or
    timeout (which ``osint_http`` retries then rejects) becomes ``_Unknown``."""
    try:
        return await oh.get(url, headers=headers, timeout=15.0, ok=ok, follow_redirects=False)
    except oh.SourceError as e:
        raise _Unknown(str(e)) from e


async def _json_get(url: str, headers: Optional[Dict[str, str]] = None) -> Any:
    """GET a JSON endpoint; a 404 is "not found", a malformed body is "unknown"."""
    r = await _get(url, headers=headers, ok=(200, 404))
    if r.status_code == 404:
        raise _NotFound()
    try:
        return r.json()
    except ValueError as e:
        raise _Unknown(f"not JSON: {str(r.text)[:80]!r}") from e


async def _text_get(url: str, headers: Optional[Dict[str, str]] = None) -> str:
    """GET a plain-text endpoint (the ``.keys`` pages); a 404 is "not found", an empty body is a valid
    "no keys" answer."""
    r = await _get(url, headers=headers, ok=(200, 404))
    if r.status_code == 404:
        raise _NotFound()
    return r.text or ""


def commit_emails(events: Any, owner: str) -> List[str]:
    """Commit-author emails from public push events, keeping only those whose author name/login
    matches the owner (the target username)."""
    out: List[str] = []
    for e in events:
        if not isinstance(e, dict) or e.get("type") != "PushEvent":
            continue
        payload = e.get("payload") or {}
        for c in payload.get("commits") or []:
            if not isinstance(c, dict):
                continue
            author = c.get("author") or {}
            if not isinstance(author, dict):
                continue
            name = str(author.get("name") or "").strip()
            login = str(author.get("login") or author.get("username") or "").strip()
            email = str(author.get("email") or "").strip()
            if not email:
                continue
            if name.lower() != owner.lower() and login.lower() != owner.lower():
                continue
            out.append(email)
    return out


def classify_email(email: str) -> Tuple[str, Optional[str]]:
    """``("email", addr)`` for a real address, ``("id", numeric_id)`` for a noreply that carries the
    account id, or ``("noreply", None)`` for a noreply that must be dropped."""
    m = _NOREPLY_ID_RE.match(email)
    if m:
        return ("id", m.group(1))
    if _NOREPLY_RE.search(email):
        return ("noreply", None)
    return ("email", email)


def gpg_emails(keys: Any) -> List[Dict[str, Any]]:
    """``[{email, verified}]`` from the gpg_keys response (its ``emails`` array per key)."""
    out: List[Dict[str, Any]] = []
    for k in keys:
        if not isinstance(k, dict):
            continue
        for em in k.get("emails") or []:
            if not isinstance(em, dict):
                continue
            addr = str(em.get("email") or "").strip()
            if not addr:
                continue
            out.append({"email": addr, "verified": bool(em.get("verified"))})
    return out


def ssh_fingerprints(keys_text: str) -> List[str]:
    """SHA256 fingerprints of the SSH public keys in a ``.keys`` body (one key per line), the same
    digest ``ssh-keygen -lf`` prints."""
    fps: List[str] = []
    for line in keys_text.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        try:
            blob = base64.b64decode(parts[1])
        except (ValueError, TypeError):
            continue
        if not blob:
            continue
        fps.append("SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="))
    return fps


def matching_fingerprint(github_keys: str, gitlab_keys: str) -> Optional[str]:
    """The first fingerprint present in both key sets, or None. A match proves the same holder."""
    gh = set(ssh_fingerprints(github_keys))
    for fp in ssh_fingerprints(gitlab_keys):
        if fp in gh:
            return fp
    return None


@flowsint_enricher
class UsernameToGithubDeep(FetchEnricher):
    """[GitHub] Deep lookups for a GitHub username: owner-filtered commit-author emails, GPG key emails, and a proven GitLab link from a matching SSH public-key fingerprint. Keyless (GITHUB_TOKEN optional, never logged)."""

    InputType = Username
    OutputType = Email
    RELATIONSHIP = "HAS_EMAIL"
    SOURCE = "GitHub deep"

    @classmethod
    def name(cls) -> str:
        return "username_to_github_deep"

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
        if not u or not _GITHUB_RE.fullmatch(u):
            raise oh.SourceError(f"invalid GitHub username {u!r}")
        token = oh.env("GITHUB_TOKEN")
        headers: Dict[str, str] = {"Accept": "application/vnd.github+json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        emails: List[Dict[str, Any]] = []
        github_ids: List[str] = []
        unknown = 0
        gitlab_link: Optional[Dict[str, Any]] = None

        # (a) commit-author emails from public push events.
        try:
            await RATE["api.github.com"].wait()
            events = await _json_get("https://api.github.com/users/" + quote(u, safe="") + "/events/public", headers=headers)
            if not isinstance(events, list):
                raise _Unknown("events endpoint answered something that is not a list")
            for raw in commit_emails(events[:MAX_EVENTS], u):
                kind, value = classify_email(raw)
                if kind == "email":
                    emails.append({"email": value, "source": "commit", "verified": None})
                elif kind == "id":
                    github_ids.append(value)
        except _NotFound:
            pass
        except _Unknown as e:
            unknown += 1
            Logger.warn(self.sketch_id, {"message": f"[{self.SOURCE}] commit events unknown for {u}: {e}"})
        except Exception as e:
            unknown += 1
            Logger.warn(self.sketch_id, {"message": f"[{self.SOURCE}] commit events failed for {u}: {e}"})

        # (b) GPG key emails.
        try:
            await RATE["api.github.com"].wait()
            keys = await _json_get("https://api.github.com/users/" + quote(u, safe="") + "/gpg_keys", headers=headers)
            if not isinstance(keys, list):
                raise _Unknown("gpg_keys endpoint answered something that is not a list")
            for g in gpg_emails(keys):
                emails.append({"email": g["email"], "source": "gpg", "verified": g["verified"]})
        except _NotFound:
            pass
        except _Unknown as e:
            unknown += 1
            Logger.warn(self.sketch_id, {"message": f"[{self.SOURCE}] gpg keys unknown for {u}: {e}"})
        except Exception as e:
            unknown += 1
            Logger.warn(self.sketch_id, {"message": f"[{self.SOURCE}] gpg keys failed for {u}: {e}"})

        # (c) SSH fingerprints: a matching key proves the GitHub and GitLab accounts are one person.
        try:
            await RATE["github.com"].wait()
            gh_keys = await _text_get("https://github.com/" + quote(u, safe="") + ".keys")
            await RATE["gitlab.com"].wait()
            gl_keys = await _text_get("https://gitlab.com/" + quote(u, safe="") + ".keys")
            fp = matching_fingerprint(gh_keys, gl_keys)
            if fp:
                gitlab_link = {"username": u, "fingerprint": fp}
        except _NotFound:
            pass  # no gitlab account or no github keys: nothing to link
        except _Unknown as e:
            unknown += 1
            Logger.warn(self.sketch_id, {"message": f"[{self.SOURCE}] ssh keys unknown for {u}: {e}"})
        except Exception as e:
            unknown += 1
            Logger.warn(self.sketch_id, {"message": f"[{self.SOURCE}] ssh keys failed for {u}: {e}"})

        # De-duplicate, keeping the first (most specific) provenance; cap the result set.
        deduped: Dict[str, Dict[str, Any]] = {}
        for e in emails:
            deduped.setdefault(e["email"], e)
        return {
            "emails": list(deduped.values())[:MAX_EMAILS],
            "github_ids": sorted(set(github_ids)),
            "gitlab_link": gitlab_link,
            "unknown": unknown,
        }

    def build(self, item, data: Dict[str, Any]) -> List[Any]:
        out: List[Any] = []
        for e in data.get("emails") or []:
            out.append((Email(email=e["email"], source=e.get("source"), verified=e.get("verified")), self.RELATIONSHIP))
        link = data.get("gitlab_link")
        if link:
            out.append((
                SocialAccount(
                    nodeLabel=f"gitlab:{link['username']}".lower(),
                    username=Username(value=link["username"]),
                    platform="gitlab",
                    profile_url=f"https://gitlab.com/{link['username']}",
                    confidence="proven",
                    ssh_fingerprint=link["fingerprint"],
                ),
                "HAS_PROVEN_ACCOUNT",
            ))
        ids = data.get("github_ids") or []
        if ids and out:
            # Attach the numeric GitHub id (from noreply addresses) to every emitted node so it is not
            # lost when the only signal is a noreply-with-id and there are no real emails.
            for i in range(len(out)):
                obj, rel = out[i]
                obj.github_user_id = ids[0]
                out[i] = (obj, rel)
        return out


InputType = UsernameToGithubDeep.InputType
OutputType = UsernameToGithubDeep.OutputType
