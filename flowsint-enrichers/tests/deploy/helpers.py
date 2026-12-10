"""Shared helpers for the deploy/patch_*.py tests.

Patches are applied to throwaway copies of the upstream files (never the repo's own sources);
the patched modules are then loaded and exercised with all network and subprocess access mocked.
"""

import importlib.util
import pathlib
import shutil
from types import ModuleType

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
DEPLOY = REPO_ROOT / "deploy"


def load_patch(name: str) -> ModuleType:
    """Import a deploy/patch_*.py script without executing its __main__ block."""
    spec = importlib.util.spec_from_file_location(name, DEPLOY / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def copy_upstream(tmp_path: pathlib.Path, *relpaths: str) -> pathlib.Path:
    """Copy upstream files into a fake /app root and return it."""
    root = tmp_path / "app"
    for rel in relpaths:
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO_ROOT / rel, dst)
    return root


def load_module(root: pathlib.Path, rel: str, name: str) -> ModuleType:
    """Load a (patched) module from the fake root under a unique module name.

    The name may be dotted (e.g. tools.network.asnmap_e3) so relative imports
    inside the loaded file resolve against the installed packages.
    """
    spec = importlib.util.spec_from_file_location(name, root / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
