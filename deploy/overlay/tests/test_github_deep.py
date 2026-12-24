"""GitHub deep lookup enricher, mocked: emails, owner filter, noreply ids, GPG, SSH match, isolation."""

import asyncio
from typing import Any, Dict, List

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.social.to_github_deep import (
    UsernameToGithubDeep,
    classify_email,
    commit_emails,
    gpg_emails,
    matching_fingerprint,
    ssh_fingerprints,
)
from flowsint_types.email import Email
from flowsint_types.username import Username

EVENTS = [
    {"type": "PushEvent", "payload": {"commits": [
        {"author": {"name": "octocat", "email": "octo@example.com"}},
        {"author": {"name": "Other Person", "email": "stranger@example.com"}},
        {"author": {"name": "octocat", "email": "12345678+octocat@users.noreply.github.com"}},
        {"author": {"name": "octocat", "email": "octocat@users.noreply.github.com"}},
    ]}},
    {"type": "WatchEvent", "payload": {}},
]

GPG_KEYS = [
    {"id": 1, "emails": [{"email": "gpg@example.com", "verified": True}]},
    {"id": 2, "emails": [{"email": "gpg2@example.com", "verified": False}]},
]

# Two valid ed25519 public keys with distinct, deterministic fingerprints.
SSH_A = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f octo"
SSH_B = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq other"


def _fp(key: str) -> str:
    return ssh_fingerprints(key)[0]


def _stub(monkeypatch, router):
    calls: List[Dict[str, Any]] = []

    async def _get(url, **kw):
        calls.append({"url": url, **kw})
        return router(url, kw)

    monkeypatch.setattr(oh, "get", _get)
    return calls


class Resp:
    def __init__(self, status_code=200, payload=None, text=""):
        self.status_code = status_code
        self.text = text if payload is None else ""
        self._payload = payload

    def json(self):
        return self._payload


def _run(enricher, items):
    results = asyncio.run(enricher.scan(items))
    return enricher.postprocess(results, items)


# ---- metadata --------------------------------------------------------------
def test_metadata() -> None:
    assert UsernameToGithubDeep.name() == "username_to_github_deep"
    assert UsernameToGithubDeep.category() == "Username"
    assert UsernameToGithubDeep.key() == "value"
    assert UsernameToGithubDeep.input_schema()["type"] == "Username"
    assert UsernameToGithubDeep.output_schema()["type"] == "Email"


def test_no_vault_secret_is_declared() -> None:
    assert not any(p["type"] == "vaultSecret" for p in UsernameToGithubDeep.get_params_schema())


# ---- pure helpers ----------------------------------------------------------
def test_commit_emails_keep_only_owner() -> None:
    assert commit_emails(EVENTS, "octocat") == [
        "octo@example.com",
        "12345678+octocat@users.noreply.github.com",
        "octocat@users.noreply.github.com",
    ]


def test_commit_emails_match_login_when_present() -> None:
    events = [{"type": "PushEvent", "payload": {"commits": [
        {"author": {"name": "Real Name", "login": "octocat", "email": "login@example.com"}},
        {"author": {"name": "Real Name", "login": "someoneelse", "email": "no@example.com"}},
    ]}}]
    assert commit_emails(events, "octocat") == ["login@example.com"]


def test_classify_email() -> None:
    assert classify_email("octo@example.com") == ("email", "octo@example.com")
    assert classify_email("12345678+octocat@users.noreply.github.com") == ("id", "12345678")
    assert classify_email("octocat@users.noreply.github.com") == ("noreply", None)
    assert classify_email("x@noreply.github.com") == ("noreply", None)


def test_gpg_emails_keep_verified_flag() -> None:
    assert gpg_emails(GPG_KEYS) == [
        {"email": "gpg@example.com", "verified": True},
        {"email": "gpg2@example.com", "verified": False},
    ]


def test_ssh_fingerprint_is_deterministic() -> None:
    assert ssh_fingerprints(SSH_A)[0] == ssh_fingerprints(SSH_A)[0]
    assert ssh_fingerprints(SSH_A) != ssh_fingerprints(SSH_B)
    assert ssh_fingerprints(SSH_A)[0].startswith("SHA256:")


def test_matching_fingerprint_finds_the_shared_key() -> None:
    assert matching_fingerprint(SSH_A + "\n", SSH_B + "\n" + SSH_A + "\n") == _fp(SSH_A)
    assert matching_fingerprint(SSH_A, SSH_B) is None
    assert matching_fingerprint("", SSH_A) is None


# ---- full scan -------------------------------------------------------------
def _router_all_hit():
    def router(url, kw):
        u = url
        if "/events/public" in u:
            return Resp(payload=EVENTS)
        if "/gpg_keys" in u:
            return Resp(payload=GPG_KEYS)
        if u.endswith(".keys"):
            return Resp(text=SSH_A if "github.com" in u else SSH_A + "\n" + SSH_B)
        return Resp(status_code=404, text="not found")

    return router


def test_deep_lookup_emits_emails_and_proven_gitlab(make_enricher, monkeypatch) -> None:
    _stub(monkeypatch, _router_all_hit())

    out = _run(make_enricher(UsernameToGithubDeep, {}), [Username(value="octocat")])

    emails = [o for o in out if isinstance(o, Email)]
    accounts = [o for o in out if o.__class__.__name__ == "SocialAccount"]

    assert {e.email for e in emails} == {"octo@example.com", "gpg@example.com", "gpg2@example.com"}
    assert len(accounts) == 1
    gl = accounts[0]
    assert gl.platform == "gitlab"
    assert gl.confidence == "proven"
    assert gl.ssh_fingerprint == _fp(SSH_A)
    assert gl.nodeLabel == "gitlab:octocat"


def test_noreply_with_id_is_emitted_as_github_user_id(make_enricher, monkeypatch) -> None:
    def router(url, kw):
        if "/events/public" in url:
            return Resp(payload=[{"type": "PushEvent", "payload": {"commits": [
                {"author": {"name": "octocat", "email": "12345678+octocat@users.noreply.github.com"}},
                {"author": {"name": "octocat", "email": "octo@example.com"}},
            ]}}])
        if "/gpg_keys" in url:
            return Resp(payload=[])
        if url.endswith(".keys"):
            return Resp(text=SSH_B)  # no gitlab match
        return Resp(status_code=404)

    _stub(monkeypatch, router)

    out = _run(make_enricher(UsernameToGithubDeep, {}), [Username(value="octocat")])

    emails = [o for o in out if isinstance(o, Email)]
    assert {e.email for e in emails} == {"octo@example.com"}
    assert all(getattr(e, "github_user_id", None) == "12345678" for e in emails)
    # the noreply address itself is never emitted
    assert "12345678+octocat@users.noreply.github.com" not in {e.email for e in emails}


def test_no_gitlab_match_emits_no_proven_account(make_enricher, monkeypatch) -> None:
    def router(url, kw):
        if "/events/public" in url:
            return Resp(payload=[])
        if "/gpg_keys" in url:
            return Resp(payload=[])
        if url.endswith(".keys"):
            return Resp(text=SSH_A if "github.com" in url else SSH_B)  # different keys -> no match
        return Resp(status_code=404)

    _stub(monkeypatch, router)

    out = _run(make_enricher(UsernameToGithubDeep, {}), [Username(value="octocat")])

    assert out == []


def test_events_404_is_not_an_error_and_others_survive(make_enricher, monkeypatch) -> None:
    def router(url, kw):
        if "/events/public" in url:
            return Resp(status_code=404, text="not found")  # user has no public events / not found
        if "/gpg_keys" in url:
            return Resp(payload=GPG_KEYS)
        if url.endswith(".keys"):
            return Resp(text=SSH_A if "github.com" in url else SSH_B)
        return Resp(status_code=404)

    _stub(monkeypatch, router)

    out = _run(make_enricher(UsernameToGithubDeep, {}), [Username(value="octocat")])

    emails = [o for o in out if isinstance(o, Email)]
    assert {e.email for e in emails} == {"gpg@example.com", "gpg2@example.com"}


def test_one_source_fails_others_survive(make_enricher, monkeypatch) -> None:
    def router(url, kw):
        if "/events/public" in url:
            raise oh.SourceError("HTTP 500")
        if "/gpg_keys" in url:
            return Resp(payload=GPG_KEYS)
        if url.endswith(".keys"):
            return Resp(text=SSH_A if "github.com" in url else SSH_B)
        return Resp(status_code=404)

    _stub(monkeypatch, router)

    out = _run(make_enricher(UsernameToGithubDeep, {}), [Username(value="octocat")])

    emails = [o for o in out if isinstance(o, Email)]
    assert {e.email for e in emails} == {"gpg@example.com", "gpg2@example.com"}


def test_invalid_username_makes_no_request(make_enricher, monkeypatch) -> None:
    calls = _stub(monkeypatch, _router_all_hit())

    out = _run(make_enricher(UsernameToGithubDeep, {}), [Username(value="not/valid!")])

    assert out == []
    assert calls == []


def test_token_is_sent_as_bearer_and_never_in_the_url(make_enricher, monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_SECRET_TOKEN")
    calls = _stub(monkeypatch, _router_all_hit())

    _run(make_enricher(UsernameToGithubDeep, {}), [Username(value="octocat")])

    auth_calls = [c for c in calls if "api.github.com" in c["url"]]
    assert auth_calls
    for c in auth_calls:
        assert c["headers"]["Authorization"] == "Bearer ghp_SECRET_TOKEN"
        assert "ghp_SECRET_TOKEN" not in c["url"]
    assert all(c["follow_redirects"] is False for c in calls)

