"""Tests for Kali Arsenal bridge security guardrails and new Holehe/Kali/Email-correlation enrichers."""

import importlib.util
import pathlib
from unittest.mock import MagicMock

import pytest

from flowsint_enrichers.domain import to_kali_dnstwist
from flowsint_enrichers.email import to_holehe
from flowsint_enrichers.finding import to_kali_searchsploit
from flowsint_enrichers.individual import to_email_candidates
from flowsint_enrichers.website import to_kali_nuclei
from flowsint_types.domain import Domain
from flowsint_types.email import Email
from flowsint_types.finding import Finding
from flowsint_types.individual import Individual
from flowsint_types.social_account import SocialAccount
from flowsint_types.website import Website

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
BRIDGE_PATH = REPO_ROOT / "deploy" / "kali-arsenal" / "bridge.py"


def _load_bridge():
    spec = importlib.util.spec_from_file_location("kali_bridge", BRIDGE_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_bridge_allowlist_and_injection_rejection() -> None:
    bridge = _load_bridge()
    argv, timeout = bridge.build_command("holehe", "imran@hotmail.com")
    assert argv == ["holehe", "--only-used", "--no-color", "--no-clear", "imran@hotmail.com"]
    assert timeout == 60

    # Active tools must fail closed without authorized=True
    with pytest.raises(ValueError, match="authorized=true"):
        bridge.build_command("nuclei", "https://example.com", authorized=False)

    argv_n, _ = bridge.build_command("nuclei", "https://example.com", authorized=True)
    assert argv_n[0] == "nuclei"

    # Unknown tool & shell injection must be rejected
    with pytest.raises(ValueError):
        bridge.build_command("bash", "id")
    with pytest.raises(ValueError):
        bridge.build_command("holehe", "a@b.com; rm -rf /")
    with pytest.raises(ValueError):
        bridge.build_command("dnstwist", "example.com && cat /etc/passwd")

    # Holehe stdout parser
    parsed = bridge._parse_holehe_stdout("[+] instagram.com\n[-] twitter.com\n[+] spotify.com\n[+] instagram.com\n")
    assert parsed == ["instagram.com", "spotify.com"]


def test_email_to_holehe_build() -> None:
    enr = to_holehe.EmailToHolehe(sketch_id="s1", scan_id="c1", graph_service=MagicMock())
    em = Email(email="imran@hotmail.com")
    built = enr.build(em, {"email": "imran@hotmail.com", "sites": ["instagram.com", "spotify.com"]})
    objs = [x[0] if isinstance(x, tuple) else x for x in built]
    assert any(isinstance(o, SocialAccount) and o.platform == "Instagram" for o in objs)
    assert any(isinstance(o, SocialAccount) and o.platform == "Spotify" for o in objs)
    assert any(isinstance(o, Finding) and "2 platform(s)" in (o.title or "") for o in objs)


def test_individual_to_email_candidates() -> None:
    cands_personal = to_email_candidates.candidate_emails("Imran Paul Mall")
    assert "imran.mall@gmail.com" in cands_personal
    assert "paul.mall@gmail.com" in cands_personal
    assert any(c.endswith("@hotmail.com") for c in cands_personal)

    cands_corp = to_email_candidates.candidate_emails("Imran Paul Mall", domain="4refuel.com")
    assert "imran.mall@4refuel.com" in cands_corp
    assert "imall@4refuel.com" in cands_corp
    assert "paul.mall@4refuel.com" in cands_corp

    enr = to_email_candidates.IndividualToEmailCandidates(sketch_id="s1", scan_id="c1", graph_service=MagicMock())
    person = Individual(full_name="Imran Paul Mall", first_name="Imran", last_name="Mall")
    built = enr.build(
        person,
        {"name": "Imran Paul Mall", "checked": 10, "verified": [{"email": "paul.mall@hotmail.com", "signals": ["Gravatar"]}]},
    )
    objs = [x[0] if isinstance(x, tuple) else x for x in built]
    assert any(isinstance(o, Email) and o.email == "paul.mall@hotmail.com" for o in objs)


def test_kali_dnstwist_searchsploit_and_nuclei_build() -> None:
    d_enr = to_kali_dnstwist.DomainToKaliDnstwist(sketch_id="s1", scan_id="c1", graph_service=MagicMock())
    d_built = d_enr.build(Domain(domain="4refuel.com"), {"domain": "4refuel.com", "items": [{"domain": "4refue1.com"}]})
    assert any(isinstance(x[0], Domain) and x[0].domain == "4refue1.com" for x in d_built)

    f_enr = to_kali_searchsploit.FindingToKaliSearchsploit(sketch_id="s1", scan_id="c1", graph_service=MagicMock())
    f_built = f_enr.build(
        Finding(finding_id="f1", title="Apache 2.4.49", severity="High", status="Open"),
        {"query": "Apache 2.4.49", "exploits": [{"EDB-ID": "50383", "Title": "Apache HTTP Server 2.4.49 - Path Traversal"}]},
    )
    assert any(isinstance(x[0], Finding) and x[0].finding_id == "edb-50383" for x in f_built)

    w_enr = to_kali_nuclei.WebsiteToKaliNuclei(sketch_id="s1", scan_id="c1", graph_service=MagicMock())
    w_built = w_enr.build(
        Website(url="https://example.com"),
        {
            "url": "https://example.com",
            "findings": [{"template-id": "exposed-env", "info": {"name": "Exposed .env", "severity": "high"}, "matched-at": "https://example.com/.env"}],
        },
    )
    assert any(isinstance(x[0], Finding) and "Exposed .env" in (x[0].title or "") and x[0].severity == "High" for x in w_built)
