"""Add the Cve, Finding, Technology, LegalEntity and Breach types to the "Security & Access" group in the UI type picker.

Technology is not insertable by hand upstream, so the technology enrichers could only run on nodes
another enricher had created. LegalEntity is the GLEIF LEI record the organization enricher
produces; Breach is the data-breach record the xposedornot enricher produces. Fails the build
loudly (SystemExit — a bare assert is stripped under ``python -O``) if upstream changes the anchor
line or the patch has already been applied.
"""
import pathlib
import sys

ANCHOR = '                    ("Weapon", "name", "weapon"),\n'
EXTRA = (("Cve", "cve_id"), ("Finding", "title"), ("Technology", "name"), ("LegalEntity", "lei"), ("Breach", "name"), ("Image", "url"))


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"patch_categories.py: {message}")


def patch(root: pathlib.Path) -> None:
    p = root / "flowsint-core/src/flowsint_core/core/services/type_registry_service.py"
    s = p.read_text()
    _require(s.count(ANCHOR) == 1, "upstream type_registry_service.py changed; review this patch")
    _require('("Breach", "name", None),' not in s, "already patched")
    add = ANCHOR + "".join(f'                    ("{t}", "{k}", None),\n' for t, k in EXTRA)
    p.write_text(s.replace(ANCHOR, add))
    print("patched", p)


if __name__ == "__main__":
    patch(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/app"))
