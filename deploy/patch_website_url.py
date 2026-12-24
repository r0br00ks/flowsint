"""Accept bare domain names (e.g. ``trupanion.com``) in Website.url by prepending ``https://``.

Upstream's Website type requires a full ``HttpUrl``, while the UI lets users create a Website node
with a bare domain name without warning. When an enricher later loads that node from Neo4j, Pydantic
rejects the bare URL, GraphSerializer drops ``url`` and retries, and the API returns 500.

Prepending ``https://`` in a ``before`` field validator when no scheme is present fixes both new and
already-stored Website nodes while still rejecting non-HTTP schemes (``javascript:``, ``ftp://``) and
empty strings. Fails the build loudly (SystemExit — python -O safe) if upstream drifts.
"""
import pathlib
import sys

IMPORT_ANCHOR = "from pydantic import Field, HttpUrl, model_validator\n"
IMPORT_NEW = "from pydantic import Field, HttpUrl, field_validator, model_validator\n"

VALIDATOR_ANCHOR = '    @model_validator(mode="after")\n'
VALIDATOR_NEW = '''    @field_validator("url", mode="before")
    @classmethod
    def ensure_url_scheme(cls, v):
        if isinstance(v, str):
            s = v.strip()
            if s and "://" not in s and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:(?!\\d)", s):
                s = f"https://{s}"
            return s
        return v

    @model_validator(mode="after")
'''


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"patch_website_url.py: {message}")


def patch(root: pathlib.Path) -> None:
    p = root / "flowsint-types/src/flowsint_types/website.py"
    s = p.read_text()
    _require("def ensure_url_scheme(" not in s, "already patched")
    _require(s.count(IMPORT_ANCHOR) == 1, "upstream website.py import changed; review this patch")
    _require(s.count(VALIDATOR_ANCHOR) == 1, "upstream website.py validator anchor changed; review this patch")
    s = s.replace(IMPORT_ANCHOR, IMPORT_NEW, 1)
    s = s.replace(VALIDATOR_ANCHOR, VALIDATOR_NEW, 1)
    p.write_text(s)
    print("patched", p)


if __name__ == "__main__":
    patch(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/app"))
