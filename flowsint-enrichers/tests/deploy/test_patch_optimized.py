"""Every patch must fail loudly under ``python -O`` (bare asserts are stripped there).

Each patch script runs as a real subprocess with -O against a copy of its upstream targets:
- drifted first target -> non-zero exit, and no file in the copy was written;
- clean copy           -> exit 0 and the patch markers are present.
"""

import pathlib
import subprocess
import sys

import pytest

from tests.deploy.helpers import DEPLOY, copy_upstream

ASNMAP_FILES = [
    "flowsint-enrichers/src/flowsint_enrichers/ip/to_asn.py",
    "flowsint-enrichers/src/flowsint_enrichers/domain/to_asn.py",
    "flowsint-enrichers/src/flowsint_enrichers/organization/to_asn.py",
    "flowsint-enrichers/src/flowsint_enrichers/asn/to_cidrs.py",
    "flowsint-enrichers/src/tools/network/asnmap.py",
]
SHERLOCK_FILE = "flowsint-enrichers/src/flowsint_enrichers/social/to_sherlock.py"
FRAUDSCORE_FILE = "flowsint-enrichers/src/flowsint_enrichers/ip/to_fraudscore.py"
RETIRE_FILES = [
    "flowsint-enrichers/src/flowsint_enrichers/domain/to_whois.py",
    "flowsint-enrichers/src/flowsint_enrichers/website/to_subdomain.py",
]

# (script, files to copy, file to drift, drift old, drift new, marker file, success marker)
CASES = [
    (
        "patch_asnmap",
        ASNMAP_FILES,
        ASNMAP_FILES[0],
        "    def required_params(cls) -> bool:\n        return True",
        "    def required_params(cls) -> bool:\n        return False",
        ASNMAP_FILES[0],
        "PDCP_API_KEY is not set; skipping",
    ),
    (
        "patch_sherlock",
        [SHERLOCK_FILE],
        SHERLOCK_FILE,
        "    def postprocess(",
        "    def renamed(",
        SHERLOCK_FILE,
        "SHERLOCK_TIMEOUT",
    ),
    (
        "patch_fraudscore",
        [FRAUDSCORE_FILE],
        FRAUDSCORE_FILE,
        '    """[Scamalytics] Get fraud score for an IP address."""',
        '    """[Scamalytics] Changed upstream."""',
        FRAUDSCORE_FILE,
        "Disabled: set SCAMLYTICS_API_HOST",
    ),
    (
        "patch_retire_enrichers",
        RETIRE_FILES,
        RETIRE_FILES[0],
        "@flowsint_enricher\n",
        "",
        RETIRE_FILES[0],
        "Retired by deploy/patch_retire_enrichers.py",
    ),
]


def run_patch(script: str, root: pathlib.Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-O", str(DEPLOY / f"{script}.py"), str(root)],
        capture_output=True,
        text=True,
        timeout=60,
    )


@pytest.mark.parametrize("case", CASES, ids=[c[0] for c in CASES])
def test_drifted_upstream_exits_nonzero_under_O(tmp_path, case):
    script, files, drift_rel, old, new, _, _ = case
    root = copy_upstream(tmp_path, *files)
    drifted = root / drift_rel
    text = drifted.read_text()
    assert old in text, "drift anchor no longer present in upstream; update this test"
    drifted.write_text(text.replace(old, new, 1))
    before = {rel: (root / rel).read_bytes() for rel in files}

    proc = run_patch(script, root)

    assert proc.returncode != 0, "patch must exit non-zero on drifted upstream under -O"
    assert "review this patch" in proc.stderr
    assert "patched" not in proc.stdout
    after = {rel: (root / rel).read_bytes() for rel in files}
    assert after == before, "no file may be written when an anchor guard trips"


@pytest.mark.parametrize("case", CASES, ids=[c[0] for c in CASES])
def test_clean_upstream_patches_under_O(tmp_path, case):
    script, files, _, _, _, marker_rel, marker = case
    root = copy_upstream(tmp_path, *files)

    proc = run_patch(script, root)

    assert proc.returncode == 0, proc.stderr
    assert marker in (root / marker_rel).read_text()
