"""RedWitness blocked findings use a deterministic id, so two processes agree and the graph merges them."""

import hashlib
import os
import subprocess
import sys

from flowsint_enrichers.website.to_test_redwitness import _blocked_id

URL = "http://example.com/chat"


def test_blocked_id_is_a_sha256_digest_not_a_hash() -> None:
    digest = hashlib.sha256(URL.strip().encode("utf-8")).hexdigest()[:12]
    assert _blocked_id(URL) == f"redwitness-blocked-{digest}"


def test_blocked_id_agrees_across_processes() -> None:
    # A second Python process with a different hash seed must build the same id for the same URL.
    here = _blocked_id(URL)
    code = (
        "import hashlib, sys; u = sys.argv[1]; "
        "print('redwitness-blocked-' + hashlib.sha256(u.strip().encode('utf-8')).hexdigest()[:12])"
    )
    other = subprocess.run(
        [sys.executable, "-c", code, URL],
        env={**os.environ, "PYTHONHASHSEED": "424242"},
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()

    assert other == here


def test_the_old_hash_id_would_not_agree_across_processes() -> None:
    # Document why hash() cannot be used: it is salted per process, so the two ids differ.
    code = "import sys; print(abs(hash(sys.argv[1])) % 10**8)"
    a = subprocess.run(
        [sys.executable, "-c", code, URL],
        env={**os.environ, "PYTHONHASHSEED": "1"},
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    b = subprocess.run(
        [sys.executable, "-c", code, URL],
        env={**os.environ, "PYTHONHASHSEED": "2"},
        capture_output=True, text=True, check=True,
    ).stdout.strip()

    assert a != b
