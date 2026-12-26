"""Tests for People OSINT Pack 1 (individual_to_web_presence & individual_to_verified_usernames)."""

from unittest.mock import MagicMock

from flowsint_enrichers.individual import to_verified_usernames, to_web_presence
from flowsint_types.domain import Domain
from flowsint_types.email import Email
from flowsint_types.finding import Finding
from flowsint_types.individual import Individual
from flowsint_types.social_account import SocialAccount
from flowsint_types.username import Username
from flowsint_types.website import Website


def test_parse_social_url_recognizes_major_platforms() -> None:
    assert to_web_presence.parse_social_url("https://www.linkedin.com/in/imran-paul-mall/") == ("LinkedIn", "imran-paul-mall")
    assert to_web_presence.parse_social_url("https://github.com/imranmall") == ("GitHub", "imranmall")
    assert to_web_presence.parse_social_url("https://www.instagram.com/imran.mall/") == ("Instagram", "imran.mall")
    assert to_web_presence.parse_social_url("https://x.com/imranmall") == ("X", "imranmall")
    assert to_web_presence.parse_social_url("https://techbrooks.ca/team") is None


def test_individual_to_web_presence_spawns_social_handles_emails_and_sites() -> None:
    enr = to_web_presence.IndividualToWebPresence(sketch_id="s1", scan_id="c1", graph_service=MagicMock())
    person = Individual(full_name="Imran Paul Mall", first_name="Imran", last_name="Mall")
    data = {
        "name": "Imran Paul Mall",
        "hits": [
            {
                "url": "https://www.linkedin.com/in/imran-paul-mall",
                "title": "Imran Paul Mall - Engineer",
                "content": "Reach out at imran@techbrooks.ca",
            },
            {
                "url": "https://github.com/imranmall",
                "title": "imranmall (Imran Paul Mall)",
                "content": "Open source repos",
            },
            {
                "url": "https://acme.example.com/about",
                "title": "Team - Acme",
                "content": "Imran Paul Mall joined Acme.",
            },
        ],
    }
    built = enr.build(person, data)
    objs = [x[0] if isinstance(x, tuple) else x for x in built]
    assert any(isinstance(o, SocialAccount) and o.platform == "LinkedIn" for o in objs)
    assert any(isinstance(o, SocialAccount) and o.platform == "GitHub" for o in objs)
    assert any(isinstance(o, Username) and o.value == "imranmall" for o in objs)
    assert any(isinstance(o, Email) and o.email == "imran@techbrooks.ca" for o in objs)
    assert any(isinstance(o, Website) and "acme.example.com" in str(o.url) for o in objs)
    assert any(isinstance(o, Domain) and o.domain == "acme.example.com" for o in objs)
    assert any(isinstance(o, Finding) and "2 social profile(s)" in (o.title or "") for o in objs)


def test_candidate_handles_and_verified_usernames() -> None:
    handles = to_verified_usernames.candidate_handles("Imran Paul Mall")
    assert "imranpaulmall" in handles
    assert "imranmall" in handles
    assert "imran_mall" in handles

    enr = to_verified_usernames.IndividualToVerifiedUsernames(sketch_id="s1", scan_id="c1", graph_service=MagicMock())
    person = Individual(full_name="Imran Paul Mall", first_name="Imran", last_name="Mall")
    built = enr.build(
        person,
        [{"platform": "GitHub", "handle": "imranmall", "url": "https://github.com/imranmall", "display_name": "Imran Mall", "bio": "Dev"}],
    )
    objs = [x[0] if isinstance(x, tuple) else x for x in built]
    assert any(isinstance(o, Username) and o.value == "imranmall" for o in objs)
    assert any(isinstance(o, SocialAccount) and o.platform == "GitHub" for o in objs)
