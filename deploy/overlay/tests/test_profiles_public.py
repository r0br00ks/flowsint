"""username_to_profiles_public: canned JSON per platform, validation, failure isolation, stable labels, Keybase proofs."""

import asyncio
import json
from typing import Any, Dict, List

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.social.to_profiles_public import (
    UsernameToProfilesPublic,
    validate_username,
)
from flowsint_types.username import Username

# ---- canned responses -----------------------------------------------------
GITHUB = {
    "login": "octocat", "html_url": "https://github.com/octocat", "name": "The Octocat",
    "bio": "gh bio", "company": "GitHub", "location": "San Francisco", "blog": "https://github.blog",
    "created_at": "2011-01-25T18:44:36Z", "public_repos": 8, "followers": 9999,
}
GITLAB = [{"username": "octocat", "name": "Octo Cat", "web_url": "https://gitlab.com/octocat", "bio": "gl bio", "location": "Earth", "created_at": "2012-01-01T00:00:00.000Z", "followers": 5}]
KEYBASE = {
    "status": {"code": 0},
    "them": [{
        "basics": {"username": "octocat", "full_name": "Octo Cat"},
        "profile": {"bio": "kb bio", "location": "Somewhere", "followers_count": 12},
        "proofs_summary": {"all": [
            {"proof_type": "twitter", "nametag": "octocat", "service_url": "https://twitter.com/octocat"},
            {"proof_type": "github", "nametag": "octocat", "service_url": "https://gist.github.com/octocat"},
        ]},
    }],
}
BLUESKY = {"handle": "octocat.bsky.social", "displayName": "Octo Cat", "description": "bsky bio", "createdAt": "2023-05-01T00:00:00.000Z", "followersCount": 42}
MASTODON = {"username": "octocat", "acct": "octocat", "display_name": "Octo", "note": "<p>masto bio</p>", "url": "https://mastodon.social/@octocat", "created_at": "2022-01-01T00:00:00.000Z", "followers_count": 7}
HN = {"id": "octocat", "created": 1577836800, "karma": 100, "about": "hn bio"}
LICHESS = {"id": "octocat", "username": "OctoCat", "createdAt": 1577836800000, "nbFollowers": 3, "profile": {"realName": "Octo", "bio": "chess bio", "location": "Nowhere"}}
CHESSCOM = {"username": "octocat", "name": "Octo", "url": "https://www.chess.com/member/octocat", "joined": 1577836800, "followers": 9, "location": "USA"}
DEVTO = {"username": "octocat", "name": "Octo Cat", "summary": "dev bio", "joined_at": "2020-01-01", "location": "Remote", "github_username": "octocat", "twitter_username": "octocat", "website_url": "https://example.com"}
DOCKERHUB = {"username": "octocat", "full_name": "Octo Cat", "bio": "dh bio", "location": "Somewhere", "date_joined": "2019-01-01T00:00:00Z", "profile_url": "https://hub.docker.com/u/octocat", "company": "Acme"}
LOBSTERS = {"username": "octocat", "about": "lob bio", "created_at": "2018-01-01T00:00:00.000Z", "karma": 5}


class FakeResp:
    def __init__(self, status_code: int = 200, payload: Any = None, text: str = "", json_error: bool = False):
        self.status_code = status_code
        self.text = text if payload is None else json.dumps(payload)
        self._payload = payload
        self._json_error = json_error

    def json(self) -> Any:
        if self._json_error:
            raise ValueError("not json")
        return self._payload


def stub(monkeypatch, router):
    """Stub oh.get with a router callable (url, params, headers) -> FakeResp (may raise oh.SourceError)."""
    calls: List[Dict[str, Any]] = []

    async def _get(url, params=None, headers=None, timeout=None, ok=None, follow_redirects=None, **kw):
        calls.append({"url": url, "params": params, "headers": headers, "follow_redirects": follow_redirects})
        return router(url, params, headers)

    monkeypatch.setattr(oh, "get", _get)
    return calls


def _not_found(url, params, headers):
    return FakeResp(status_code=404, text="not found")


def _run(enricher, items):
    results = asyncio.run(enricher.scan(items))
    return enricher.postprocess(results, items)


# ---- metadata -------------------------------------------------------------
def test_metadata() -> None:
    assert UsernameToProfilesPublic.name() == "username_to_profiles_public"
    assert UsernameToProfilesPublic.category() == "Username"
    assert UsernameToProfilesPublic.key() == "value"
    assert UsernameToProfilesPublic.input_schema()["type"] == "Username"
    assert UsernameToProfilesPublic.output_schema()["type"] == "SocialAccount"
    assert UsernameToProfilesPublic.RELATIONSHIP == "HAS_SOCIAL_ACCOUNT"


def test_no_secret_is_declared() -> None:
    assert not any(p["type"] == "vaultSecret" for p in UsernameToProfilesPublic.get_params_schema())


# ---- username validation --------------------------------------------------
def test_validation_rejects_path_injection_and_unicode_and_length() -> None:
    assert validate_username("github", "../../etc/passwd") is False
    assert validate_username("github", "a/b") is False
    assert validate_username("github", "a:b") is False
    assert validate_username("github", "a@b") is False
    assert validate_username("github", "a b") is False
    assert validate_username("github", "a\tb") is False
    assert validate_username("github", "al\u212aice") is False  # unicode Kelvin-sign look-alike
    assert validate_username("github", "a" * 200) is False
    assert validate_username("github", "") is False
    assert validate_username("github", "alice") is True
    assert validate_username("github", "alice-bob") is True
    # a dot is legal on GitLab/Docker/Bluesky but not on GitHub
    assert validate_username("gitlab", "alice.bob") is True
    assert validate_username("github", "alice.bob") is False
    assert validate_username("unknownplatform", "alice") is False


# ---- per-platform mapping -------------------------------------------------
def test_github_maps_fields(make_enricher, monkeypatch) -> None:
    calls = stub(monkeypatch, lambda url, p, h: FakeResp(payload=GITHUB))

    out = _run(make_enricher(UsernameToProfilesPublic, {}), [Username(value="octocat")])

    gh = [o for o in out if o.platform == "github"]
    assert len(gh) == 1
    a = gh[0]
    assert a.nodeLabel == "github:octocat"
    assert a.profile_url == "https://github.com/octocat"
    assert a.display_name == "The Octocat"
    assert a.bio == "gh bio"
    assert a.location == "San Francisco"
    assert a.created_at == "2011-01-25T18:44:36Z"
    assert a.followers_count == 9999
    assert a.confidence == "exists"
    assert a.company == "GitHub"
    assert a.blog == "https://github.blog"
    assert a.public_repos == 8
    assert calls[0]["url"] == "https://api.github.com/users/octocat"
    assert calls[0]["follow_redirects"] is False


def test_github_sends_bearer_token_and_never_logs_it(make_enricher, monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "topsecret-token")
    calls = stub(monkeypatch, lambda url, p, h: FakeResp(payload=GITHUB))

    _run(make_enricher(UsernameToProfilesPublic, {}), [Username(value="octocat")])

    assert calls[0]["headers"]["Authorization"] == "Bearer topsecret-token"
    from flowsint_core.core.logger import Logger
    assert not any("topsecret-token" in str(m) for _, _, m in Logger.calls)


def test_github_without_token_has_no_auth_header(make_enricher, monkeypatch) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    calls = stub(monkeypatch, lambda url, p, h: FakeResp(payload=GITHUB))

    _run(make_enricher(UsernameToProfilesPublic, {}), [Username(value="octocat")])

    assert "Authorization" not in calls[0]["headers"]


def test_keybase_proofs_mapped_to_proven_accounts(make_enricher, monkeypatch) -> None:
    stub(monkeypatch, lambda url, p, h: FakeResp(payload=KEYBASE) if "keybase.io" in url else _not_found(url, p, h))

    out = _run(make_enricher(UsernameToProfilesPublic, {}), [Username(value="octocat")])

    kb = [o for o in out if o.platform == "keybase"]
    assert len(kb) == 1
    assert kb[0].confidence == "exists"
    assert kb[0].display_name == "Octo Cat"
    assert kb[0].followers_count == 12
    proven = [o for o in out if o.confidence == "proven"]
    assert {(o.platform, o.username.value) for o in proven} == {("twitter", "octocat"), ("github", "octocat")}
    assert all(o.nodeLabel == f"{o.platform}:octocat" for o in proven)


def test_proven_accounts_use_the_proven_relationship(make_enricher, monkeypatch, graph) -> None:
    stub(monkeypatch, lambda url, p, h: FakeResp(payload=KEYBASE) if "keybase.io" in url else _not_found(url, p, h))

    _run(make_enricher(UsernameToProfilesPublic, {}), [Username(value="octocat")])

    assert ("octocat", "twitter:octocat", "HAS_PROVEN_ACCOUNT") in graph.relationships


# ---- status handling ------------------------------------------------------
def test_404_is_silent_not_found(make_enricher, monkeypatch) -> None:
    stub(monkeypatch, _not_found)

    out = _run(make_enricher(UsernameToProfilesPublic, {}), [Username(value="octocat")])

    assert out == []


def test_429_is_unknown_and_warned_not_absent(make_enricher, monkeypatch) -> None:
    def router(url, p, h):
        raise oh.SourceError("HTTP 429: rate limited")

    stub(monkeypatch, router)

    out = _run(make_enricher(UsernameToProfilesPublic, {}), [Username(value="octocat")])

    assert out == []
    from flowsint_core.core.logger import Logger
    assert any("unknown" in str(m) for lvl, _, m in Logger.calls if lvl == "warn")


def test_malformed_json_is_unknown(make_enricher, monkeypatch) -> None:
    stub(monkeypatch, lambda url, p, h: FakeResp(status_code=200, json_error=True))

    out = _run(make_enricher(UsernameToProfilesPublic, {}), [Username(value="octocat")])

    assert out == []


def test_hackernews_null_body_is_not_found(make_enricher, monkeypatch) -> None:
    stub(monkeypatch, lambda url, p, h: FakeResp(status_code=200, payload=None) if "hacker-news" in url else _not_found(url, p, h))

    out = _run(make_enricher(UsernameToProfilesPublic, {}), [Username(value="octocat")])

    assert out == []


def test_one_platform_fails_others_survive(make_enricher, monkeypatch) -> None:
    def router(url, p, h):
        if "api.github.com" in url:
            raise oh.SourceError("HTTP 500")
        if "gitlab.com" in url:
            return FakeResp(payload=GITLAB)
        return _not_found(url, p, h)

    stub(monkeypatch, router)

    out = _run(make_enricher(UsernameToProfilesPublic, {}), [Username(value="octocat")])

    assert [o.platform for o in out] == ["gitlab"]
    assert out[0].nodeLabel == "gitlab:octocat"


def test_invalid_username_makes_no_request(make_enricher, monkeypatch) -> None:
    calls = stub(monkeypatch, lambda url, p, h: FakeResp(payload=GITHUB))

    out = _run(make_enricher(UsernameToProfilesPublic, {}), [Username(value="../../etc/passwd")])

    assert out == []
    assert calls == []  # no platform was even asked


# ---- stable labels --------------------------------------------------------
def test_stable_labels_same_input_twice(make_enricher) -> None:
    p = {"platform": "github", "username": "OctoCat", "url": "https://github.com/OctoCat", "followers": 5}
    a = make_enricher(UsernameToProfilesPublic, {}).build(None, {"profiles": [p]})
    b = make_enricher(UsernameToProfilesPublic, {}).build(None, {"profiles": [p]})

    assert a[0][0].nodeLabel == b[0][0].nodeLabel == "github:octocat"


def test_created_at_timestamps_normalise(make_enricher, monkeypatch) -> None:
    stub(monkeypatch, lambda url, p, h: FakeResp(payload=HN) if "hacker-news" in url else _not_found(url, p, h))

    out = _run(make_enricher(UsernameToProfilesPublic, {}), [Username(value="octocat")])

    hn = [o for o in out if o.platform == "hackernews"]
    assert len(hn) == 1
    assert hn[0].created_at.startswith("2020-01-01")
    assert hn[0].karma == 100
