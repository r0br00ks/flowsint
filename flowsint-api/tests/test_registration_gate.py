"""Registration gate (E1): pure logic plus an AST contract for the deploy patch."""

import ast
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


# --- pure gate logic -------------------------------------------------------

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


def test_allowlist_refuses_non_ascii_email(monkeypatch):
    """A non-ASCII lookalike must not fold onto an allowlisted ASCII address.

    U+212A (KELVIN SIGN) lowercases to ``k`` under str.lower(), so without an ASCII guard
    "\u212aarl@example.com" would match "karl@example.com".
    """
    monkeypatch.setenv("FLOWSINT_REGISTRATION", "allowlist")
    monkeypatch.setenv("FLOWSINT_REGISTRATION_ALLOWLIST", "karl@example.com")
    assert registration.registration_allowed("\u212aarl@example.com") is False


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


# --- AST contract for the patched output -----------------------------------

def _run_patch(tmp_path: pathlib.Path) -> tuple[str, str]:
    auth_route = pathlib.Path("flowsint-api/app/api/routes/auth.py")
    auth_service = pathlib.Path("flowsint-core/src/flowsint_core/core/services/auth_service.py")
    (tmp_path / auth_route.parent).mkdir(parents=True)
    (tmp_path / auth_service.parent).mkdir(parents=True)
    (tmp_path / auth_route).write_text((REPO_ROOT / auth_route).read_text())
    (tmp_path / auth_service).write_text((REPO_ROOT / auth_service).read_text())

    env = dict(os.environ)
    env["FLOWSINT_APP_ROOT"] = str(tmp_path)
    proc = subprocess.run(
        [sys.executable, str(PATCH_PY)], env=env, capture_output=True, text=True
    )
    assert proc.returncode == 0, proc.stderr
    return (tmp_path / auth_route).read_text(), (tmp_path / auth_service).read_text()


def _function_names(func: ast.FunctionDef) -> set[str]:
    return {n.id for n in ast.walk(func) if isinstance(n, ast.Name)}


def test_patch_produces_a_single_gated_register(tmp_path):
    """The patched AuthService has exactly one ``register`` and it references the gate."""
    _, patched_service = _run_patch(tmp_path)

    tree = ast.parse(patched_service)
    auth_service = next(
        n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "AuthService"
    )
    register_methods = [
        n for n in auth_service.body if isinstance(n, ast.FunctionDef) and n.name == "register"
    ]
    assert len(register_methods) == 1, "AuthService must contain exactly one register()"

    body = register_methods[0].body
    names = _function_names(register_methods[0])
    assert "registration_allowed" in names
    assert "RegistrationNotAllowed" in names

    # The gate check must run before the existing-user lookup, so a non-allowed address always
    # gets the same 403 and can never fall through to the 400 "email already registered" path.
    gate_idx = next(i for i, stmt in enumerate(body) if isinstance(stmt, ast.If))
    lookup_idx = next(
        i
        for i, stmt in enumerate(body)
        if isinstance(stmt, ast.Assign)
        and any(
            isinstance(t, ast.Name) and t.id == "existing_user" for t in stmt.targets
        )
    )
    assert gate_idx < lookup_idx


def test_patch_produces_a_single_gated_register_route(tmp_path):
    """The patched route has exactly one ``register`` and it enforces the gate with 403."""
    patched_route, _ = _run_patch(tmp_path)

    tree = ast.parse(patched_route)
    register_fns = [
        n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "register"
    ]
    assert len(register_fns) == 1

    names = _function_names(register_fns[0])
    assert "registration_allowed" in names
    assert "HTTPException" in names

    # The 403 refusal must carry a constant message, never the allowlist value.
    assert "FLOWSINT_REGISTRATION_ALLOWLIST" not in patched_route
