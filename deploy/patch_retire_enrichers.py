"""Retire two broken upstream enrichers that have working overlay replacements.

domain_to_whois: upstream's python-whois parser rejects redacted WHOIS emails; the overlay's
domain_to_whois_rdap (to_whois_rdap.py) covers it. website_to_subdomains: its c99.nl source
returns bad JSON and needs a paid key; the overlay's domain_to_subdomains_passive
(to_subdomains_passive.py) covers subdomain discovery from free passive sources.

The patch removes only the @flowsint_enricher registration decorator inside the image, so the
enrichers disappear from the UI and API while the upstream files stay intact and importable.
Fails the build loudly if upstream changes the anchor lines.
"""
import pathlib
import sys

RETIRE = {
    "flowsint-enrichers/src/flowsint_enrichers/domain/to_whois.py": (
        "domain_to_whois",
        "domain_to_whois_rdap",
        "upstream's WHOIS parser rejects redacted emails",
    ),
    "flowsint-enrichers/src/flowsint_enrichers/website/to_subdomain.py": (
        "website_to_subdomains",
        "domain_to_subdomains_passive",
        "the c99.nl source returns bad JSON and needs a paid key",
    ),
}


def patch(root: pathlib.Path) -> None:
    for rel, (name, replacement, reason) in RETIRE.items():
        p = root / rel
        s = p.read_text()
        assert "Retired by deploy/patch_retire_enrichers.py" not in s, f"already patched: {rel}"
        anchor = "@flowsint_enricher\n"
        assert s.count(anchor) == 1, f"upstream {rel} changed; review this patch"
        assert f'return "{name}"' in s, f"upstream {rel} no longer defines {name}; review this patch"
        comment = (
            f"# Retired by deploy/patch_retire_enrichers.py: {reason}.\n"
            f"# Use the overlay replacement '{replacement}' instead.\n"
        )
        s = s.replace(anchor, comment)
        p.write_text(s)
        print("retired", name, "->", replacement)


if __name__ == "__main__":
    patch(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/app"))
