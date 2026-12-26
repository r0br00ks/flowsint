"""Tests for People OSINT Pack 1 (individual_to_web_presence & individual_to_verified_usernames)."""

from unittest.mock import MagicMock

from flowsint_enrichers.individual import to_verified_usernames, to_web_presence
from flowsint_types.address import Location
from flowsint_types.domain import Domain
from flowsint_types.email import Email
from flowsint_types.finding import Finding
from flowsint_types.individual import Individual
from flowsint_types.organization import Organization
from flowsint_types.social_account import SocialAccount
from flowsint_types.username import Username
from flowsint_types.website import Website


def test_parse_social_url_recognizes_major_platforms() -> None:
    assert to_web_presence.parse_social_url("https://www.linkedin.com/in/imran-paul-mall/") == ("LinkedIn", "imran-paul-mall")
    assert to_web_presence.parse_social_url("https://github.com/imranmall") == ("GitHub", "imranmall")
    assert to_web_presence.parse_social_url("https://www.instagram.com/imran.mall/") == ("Instagram", "imran.mall")
    assert to_web_presence.parse_social_url("https://x.com/imranmall") == ("X", "imranmall")
    assert to_web_presence.parse_social_url("https://www.facebook.com/paul.mall.77") == ("Facebook", "paul.mall.77")
    assert to_web_presence.parse_social_url("https://techbrooks.ca/team") is None


def test_name_variants_and_flexible_dorks() -> None:
    variants = to_web_presence.name_variants("Imran Paul Mall")
    assert variants == ["Imran Paul Mall", "Paul Imran Mall"]
    dorks = to_web_presence.build_dorks("Imran Paul Mall")
    assert any('"Imran Paul Mall" OR "Paul Imran Mall"' in d for d in dorks)
    assert any("Imran Paul Mall site:linkedin.com/in OR site:facebook.com" == d for d in dorks)
    assert to_web_presence.name_variants("Jane Doe") == ["Jane Doe"]


def test_extract_organizations_and_locations_from_bios() -> None:
    orgs = to_web_presence.extract_organizations(
        "Paul Imran Mall - Systems Admin at 4Refuel | LinkedIn",
        "Experience: 4Refuel · Education: BCIT · Location: Langley, British Columbia, Canada · 200 connections",
        person_name="Imran Paul Mall",
    )
    assert "4Refuel" in orgs

    locs = to_web_presence.extract_locations(
        "Paul Imran Mall | Facebook",
        "Works at 4Refuel. Lives in Langley, British Columbia.",
    )
    assert any(city == "Langley" for _, city, _ in locs)


def test_individual_to_web_presence_spawns_social_orgs_locations_emails_and_sites() -> None:
    enr = to_web_presence.IndividualToWebPresence(sketch_id="s1", scan_id="c1", graph_service=MagicMock())
    person = Individual(full_name="Imran Paul Mall", first_name="Imran", last_name="Mall")
    data = {
        "name": "Imran Paul Mall",
        "hits": [
            {
                "url": "https://www.linkedin.com/in/paul-imran-mall-a92b2834",
                "title": "Paul Imran Mall - IT Specialist at 4Refuel | LinkedIn",
                "content": "Experience: 4Refuel · Location: Langley, British Columbia, Canada · Reach out at imran@techbrooks.ca",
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
    rels = {type(x[0]): x[1] for x in built if isinstance(x, tuple)}
    assert any(isinstance(o, SocialAccount) and o.platform == "LinkedIn" for o in objs)
    assert any(isinstance(o, SocialAccount) and o.platform == "GitHub" for o in objs)
    assert any(isinstance(o, Username) and o.value == "imranmall" for o in objs)
    assert any(isinstance(o, Email) and o.email == "imran@techbrooks.ca" for o in objs)
    assert any(isinstance(o, Organization) and o.name == "4Refuel" for o in objs)
    assert rels.get(Organization) == "WORKS_AT"
    assert any(isinstance(o, Location) and o.city == "Langley" for o in objs)
    assert rels.get(Location) == "LOCATED_IN"
    assert any(isinstance(o, Website) and "acme.example.com" in str(o.url) for o in objs)
    assert any(isinstance(o, Domain) and o.domain == "acme.example.com" for o in objs)
    assert any(isinstance(o, Finding) and "2 social" in (o.title or "") and "1 org(s)" in (o.title or "") for o in objs)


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
