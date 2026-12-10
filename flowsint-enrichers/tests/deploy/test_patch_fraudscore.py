"""Tests for deploy/patch_fraudscore.py — disabled until the account's API host is set.

requests is fully mocked; no HTTP call leaves the process. Credential values are dummies.
"""

import types

import pytest

from flowsint_types.ip import Ip
from tests.deploy.helpers import copy_upstream, load_module, load_patch

REL = "flowsint-enrichers/src/flowsint_enrichers/ip/to_fraudscore.py"

OK_PAYLOAD = {
    "scamalytics": {
        "status": "ok",
        "scamalytics_score": 50,
        "scamalytics_risk": "medium",
        "scamalytics_proxy": {"is_vpn": True, "is_datacenter": False},
    }
}


@pytest.fixture
def patched(tmp_path, monkeypatch):
    root = copy_upstream(tmp_path, REL)
    load_patch("patch_fraudscore").patch(root)
    mod = load_module(root, REL, "e3_patched_fraudscore")
    monkeypatch.setenv("SCAMLYTICS_USERNAME", "test-user")
    monkeypatch.setenv("SCAMLYTICS_API_KEY", "test-key")
    monkeypatch.delenv("SCAMLYTICS_API_HOST", raising=False)
    return mod


def install_requests(monkeypatch, mod, status=200, payload=None, text=""):
    calls = []

    def get(url, timeout=None):
        calls.append(url)
        return types.SimpleNamespace(
            status_code=status, text=text, json=lambda: payload
        )

    monkeypatch.setattr(mod, "requests", types.SimpleNamespace(get=get))
    return calls


@pytest.mark.asyncio
async def test_disabled_without_host(patched, monkeypatch, capsys):
    calls = install_requests(monkeypatch, patched)
    enricher = patched.IpToFraudScore(sketch_id="s", scan_id="t")
    results = await enricher.scan([Ip(address="192.0.2.1")])

    assert results == []
    assert calls == []  # no guessed-host request is sent
    assert "Disabled: set SCAMLYTICS_API_HOST" in capsys.readouterr().out


@pytest.mark.asyncio
async def test_env_host_enables_lookup(patched, monkeypatch):
    monkeypatch.setenv("SCAMLYTICS_API_HOST", "api11")
    calls = install_requests(monkeypatch, patched, payload=OK_PAYLOAD)
    enricher = patched.IpToFraudScore(sketch_id="s", scan_id="t")
    results = await enricher.scan([Ip(address="192.0.2.1")])

    assert len(results) == 1
    profile = results[0]
    assert profile.overall_risk_score == 50
    assert profile.risk_level == "medium"
    assert profile.risk_factors == ["VPN"]
    assert profile.source == "Scamalytics"
    assert calls[0].startswith("https://api11.scamalytics.com/v3/test-user/")
    assert "ip=192.0.2.1" in calls[0]


@pytest.mark.asyncio
async def test_vault_host_resolves_through_params_schema(patched, monkeypatch):
    class FakeVault:
        def get_secret(self, name):
            return {
                "SCAMLYTICS_USERNAME": "vault-user",
                "SCAMLYTICS_API_KEY": "vault-key",
                "SCAMLYTICS_API_HOST": "api12",
            }.get(name)

    calls = install_requests(monkeypatch, patched, payload=OK_PAYLOAD)
    enricher = patched.IpToFraudScore(sketch_id="s", scan_id="t", vault=FakeVault())
    await enricher.async_init()
    results = await enricher.scan([Ip(address="192.0.2.1")])

    assert len(results) == 1
    assert calls[0].startswith("https://api12.scamalytics.com/v3/vault-user/")


@pytest.mark.asyncio
async def test_404_points_at_the_host_setting(patched, monkeypatch, capsys):
    monkeypatch.setenv("SCAMLYTICS_API_HOST", "api11")
    install_requests(monkeypatch, patched, status=404, text="Not Found")
    enricher = patched.IpToFraudScore(sketch_id="s", scan_id="t")
    results = await enricher.scan([Ip(address="192.0.2.1")])

    assert results == []
    out = capsys.readouterr().out
    assert "HTTP 404 means this host is not the API node" in out


def test_host_declared_in_params_schema(patched):
    schema = {p["name"]: p for p in patched.IpToFraudScore.get_params_schema()}
    assert schema["SCAMLYTICS_API_HOST"]["type"] == "vaultSecret"
    assert schema["SCAMLYTICS_API_HOST"]["required"] is False


def test_docstring_flags_disabled_state(patched):
    assert "Disabled until SCAMLYTICS_API_HOST" in patched.IpToFraudScore.__doc__


def test_double_apply_fails_loudly(tmp_path):
    root = copy_upstream(tmp_path, REL)
    patch = load_patch("patch_fraudscore").patch
    patch(root)
    with pytest.raises(AssertionError, match="already patched"):
        patch(root)


def test_changed_upstream_fails_loudly(tmp_path):
    root = copy_upstream(tmp_path, REL)
    p = root / REL
    p.write_text(
        p.read_text().replace('os.getenv("SCAMLYTICS_API_HOST", "api12")', "changed()")
    )
    with pytest.raises(AssertionError, match="review this patch"):
        load_patch("patch_fraudscore").patch(root)
