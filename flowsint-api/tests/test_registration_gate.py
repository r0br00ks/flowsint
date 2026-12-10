"""Registration gate (E1): pure logic plus a build-apply contract for the deploy patch."""

import importlib.util
import os
import pathlib
import subprocess
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
REGISTRATION_PY = REPO_ROOT / "deploy" / "overlay" / "api" / "registration.py"
PATCH_PY = REPO_ROOT / "deploy" / "patch_registration.py"


def _load_registration():
    spec = importlib.util.spec_from_file_location("flowsint_registration", REGISTRATION_PY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


registration = _load_registration()


@pytest.fixture(autouse=True)
def _clear_gate_env(monkeypatch):
    monkeypatch.delenv("FLOWSINT_REGISTRATION", raising=False)
    monkeypatch.delenv("FLOWSINT_REGISTRATION_ALLOWLIST", raising=False)


def test_default_is_open():
    assert registration.registration_mode() == "open"
    assert registration.registration_allowed("anyone@example.com") is True


def test_closed_refuses_everyone(monkeypatch):
    monkeypatch.setenv("FLOWSINT_REGISTRATION", "closed")
    assert registration.registration_mode() == "closed"
    assert registration.registration_allowed("anyone@example.com") is False


def test_allowlist_accepts_only_listed_addresses(monkeypatch):
    monkeypatch.setenv("FLOWSINT_REGISTRATION", "allowlist")
    monkeypatch.setenv(
        "FLOWSINT_REGISTRATION_ALLOWLIST", " Alice@Example.com , bob@example.com "
    )
    assert registration.registration_allowed("alice@example.com") is True
    assert registration.registration_allowed("ALICE@EXAMPLE.COM") is True  # case-insensitive
    assert registration.registration_allowed("bob@example.com") is True
    assert registration.registration_allowed("carol@example.com") is False


def test_allowlist_with_empty_list_refuses_everyone(monkeypatch):
    monkeypatch.setenv("FLOWSINT_REGISTRATION", "allowlist")
    monkeypatch.setenv("FLOWSINT_REGISTRATION_ALLOWLIST", " ,  ")
    assert registration.registration_allowed("alice@example.com") is False


def test_unknown_mode_fails_closed(monkeypatch):
    monkeypatch.setenv("FLOWSINT_REGISTRATION", "banana")
    assert registration.registration_mode() == "closed"
    assert registration.registration_allowed("anyone@example.com") is False


def test_mode_is_case_and_whitespace_insensitive(monkeypatch):
    monkeypatch.setenv("FLOWSINT_REGISTRATION", "  Closed ")
    assert registration.registration_mode() == "closed"


def test_gate_never_logs(capsys, monkeypatch):
    monkeypatch.setenv("FLOWSINT_REGISTRATION", "allowlist")
    monkeypatch.setenv("FLOWSINT_REGISTRATION_ALLOWLIST", "secret-list@example.com")
    registration.registration_allowed("secret-list@example.com")
    registration.registration_allowed("other@example.com")
    assert capsys.readouterr().out == ""
    # The module itself must not carry any logging of the allowlist value.
    source = REGISTRATION_PY.read_text()
    assert "print(" not in source
    assert "logging" not in source


def test_patch_applies_to_vendored_source(tmp_path):
    """Run the deploy patch against a copy of the vendored source and confirm it wires the gate.

    This is the same assertion the Docker build makes, so a failing test here means the build
    would also fail (upstream drift) or the gate is missing.
    """
    # Mirror the target layout under a temp root; the patch reads /tmp/registration.py first but
    # falls back to the repo overlay file, which exists here.
    auth_route = pathlib.Path("flowsint-api/app/api/routes/auth.py")
    auth_service = pathlib.Path("flowsint-core/src/flowsint_core/core/services/auth_service.py")
    (tmp_path / auth_route.parent).mkdir(parents=True)
    (tmp_path / auth_service.parent).mkdir(parents=True)
    (tmp_path / auth_route).write_text((REPO_ROOT / auth_route).read_text())
    (tmp_path / auth_service).write_text((REPO_ROOT / auth_service).read_text())

    env = dict(os.environ)
    env["FLOWSINT_APP_ROOT"] = str(tmp_path)
    proc = subprocess.run(
        [sys.executable, str(PATCH_PY)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr

    patched_route = (tmp_path / auth_route).read_text()
    patched_service = (tmp_path / auth_service).read_text()

    # Route: gate check + 403, and a constant message that cannot leak the allowlist.
    assert "if not registration_allowed(user.email):" in patched_route
    assert 'detail="Registration is closed"' in patched_route
    assert "registration_allowed" in patched_route
    # Service: register() refuses before touching the repository.
    assert "if not registration_allowed(email):" in patched_service
    assert "raise RegistrationNotAllowed()" in patched_service
    assert "class RegistrationNotAllowed" in patched_service

    # The allowlist value must never appear in the patched route (no full-log leak).
    assert "FLOWSINT_REGISTRATION_ALLOWLIST" not in patched_route
