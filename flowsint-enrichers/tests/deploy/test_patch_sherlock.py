"""Tests for deploy/patch_sherlock.py — configurable timeout, partial results on timeout.

subprocess is fully mocked; Sherlock never runs and no real /tmp file is written.
"""

import pathlib
import subprocess
import types

import pytest

from flowsint_types.username import Username
from tests.deploy.helpers import copy_upstream, load_module, load_patch

REL = "flowsint-enrichers/src/flowsint_enrichers/social/to_sherlock.py"


@pytest.fixture
def patched(tmp_path, monkeypatch):
    root = copy_upstream(tmp_path, REL)
    load_patch("patch_sherlock").patch(root)
    mod = load_module(root, REL, "e3_patched_sherlock")
    # Keep every output file inside tmp_path instead of the real /tmp.
    monkeypatch.setattr(mod, "Path", lambda p: tmp_path / pathlib.Path(p).name)
    return mod


def install_run(monkeypatch, mod, behaviour):
    """Replace the module's subprocess with a stub; behaviour(out_path, cmd) drives the run."""
    calls = []

    def run(cmd, capture_output=False, text=False, timeout=None):
        calls.append({"cmd": cmd, "timeout": timeout})
        out = pathlib.Path(cmd[cmd.index("-o") + 1])
        return behaviour(out, cmd)

    monkeypatch.setattr(
        mod,
        "subprocess",
        types.SimpleNamespace(run=run, TimeoutExpired=subprocess.TimeoutExpired),
    )
    return calls


def ok_run(lines):
    def behaviour(out, cmd):
        out.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
        return types.SimpleNamespace(returncode=0, stderr="")

    return behaviour


@pytest.mark.asyncio
async def test_happy_path_returns_social_accounts(patched, monkeypatch):
    install_run(
        monkeypatch,
        patched,
        ok_run(["https://twitter.com/alice", "https://github.com/alice"]),
    )
    enricher = patched.SherlockEnricher(sketch_id="s", scan_id="t")
    results = await enricher.scan([Username(value="alice")])

    assert len(results) == 2
    by_platform = {r.platform: r for r in results}
    assert by_platform["twitter.com"].profile_url == "https://twitter.com/alice"
    assert by_platform["github.com"].profile_url == "https://github.com/alice"
    assert all(r.username.value == "alice" for r in results)


@pytest.mark.asyncio
async def test_timeout_keeps_partial_results(patched, monkeypatch, capsys):
    def behaviour(out, cmd):
        out.write_text("https://twitter.com/alice\n", encoding="utf-8")
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=300)

    install_run(monkeypatch, patched, behaviour)
    enricher = patched.SherlockEnricher(sketch_id="s", scan_id="t")
    results = await enricher.scan([Username(value="alice")])

    assert len(results) == 1
    assert results[0].platform == "twitter.com"
    assert "timed out after 300s; keeping partial results" in capsys.readouterr().out


@pytest.mark.asyncio
async def test_timeout_without_output_file_returns_empty(patched, monkeypatch):
    def behaviour(out, cmd):
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=300)

    install_run(monkeypatch, patched, behaviour)
    enricher = patched.SherlockEnricher(sketch_id="s", scan_id="t")
    assert await enricher.scan([Username(value="alice")]) == []


@pytest.mark.parametrize(
    "env_value,expected",
    [(None, 300), ("42", 42), ("abc", 300), ("0", 300), ("-5", 300)],
)
@pytest.mark.asyncio
async def test_timeout_is_configurable(patched, monkeypatch, env_value, expected):
    if env_value is None:
        monkeypatch.delenv("SHERLOCK_TIMEOUT", raising=False)
    else:
        monkeypatch.setenv("SHERLOCK_TIMEOUT", env_value)
    calls = install_run(monkeypatch, patched, ok_run([]))
    enricher = patched.SherlockEnricher(sketch_id="s", scan_id="t")
    await enricher.scan([Username(value="alice")])
    assert calls[0]["timeout"] == expected


@pytest.mark.asyncio
async def test_nonzero_exit_skips_username(patched, monkeypatch, capsys):
    def behaviour(out, cmd):
        return types.SimpleNamespace(returncode=1, stderr="boom")

    install_run(monkeypatch, patched, behaviour)
    enricher = patched.SherlockEnricher(sketch_id="s", scan_id="t")
    assert await enricher.scan([Username(value="alice")]) == []
    assert "Sherlock failed for alice" in capsys.readouterr().out


@pytest.mark.asyncio
async def test_one_failing_username_does_not_kill_the_batch(patched, monkeypatch):
    def behaviour(out, cmd):
        if "alice" in cmd:
            raise OSError("sherlock missing")
        out.write_text("https://github.com/bob\n", encoding="utf-8")
        return types.SimpleNamespace(returncode=0, stderr="")

    install_run(monkeypatch, patched, behaviour)
    enricher = patched.SherlockEnricher(sketch_id="s", scan_id="t")
    results = await enricher.scan([Username(value="alice"), Username(value="bob")])
    assert len(results) == 1
    assert results[0].username.value == "bob"


def test_metadata_and_postprocess_preserved(patched):
    cls = patched.SherlockEnricher
    assert cls.name() == "username_to_socials_sherlock"
    assert cls.category() == "social"
    assert cls.key() == "username"
    assert hasattr(cls, "postprocess")


def test_double_apply_fails_loudly(tmp_path):
    root = copy_upstream(tmp_path, REL)
    patch = load_patch("patch_sherlock").patch
    patch(root)
    with pytest.raises(AssertionError, match="already patched"):
        patch(root)


def test_changed_upstream_fails_loudly(tmp_path):
    root = copy_upstream(tmp_path, REL)
    p = root / REL
    p.write_text(p.read_text().replace("    def postprocess(", "    def renamed("))
    with pytest.raises(AssertionError, match="review this patch"):
        load_patch("patch_sherlock").patch(root)
