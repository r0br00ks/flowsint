"""Make the asnmap enrichers fall back gracefully when PDCP_API_KEY is absent.

asnmap v1.2.0 refuses every lookup without a ProjectDiscovery Cloud key (ErrUnAuthorized in
libs/client.go), and upstream declares the key required, so a missing key aborts the whole run
in async_init before scan() is reached. This patch makes the key optional in the four asnmap
enrichers: without it they log one clear message and skip. The tool wrapper also falls back to
the environment and raises a clear error instead of launching a binary guaranteed to fail.

Also fixes ASN construction in the three enrichers that build ASN objects: upstream passes
number= only, but the ASN type requires asn_str, so every keyed lookup died in validation.

Anchor checks fail loudly with SystemExit (a bare assert is stripped under ``python -O``)
whenever the upstream source has drifted. NOTE: the repo vendors 1.2.11 while Dockerfile.api
pins the ghcr.io/reconurge/flowsint-api:1.2.13 image; the anchors are verified against the
vendored sources only, and the build re-verifies them against the image — if a file changed
between those tags the build fails here, which is the intended tripwire. Re-check the anchors
on any version bump.
"""

import pathlib
import sys

# (file, builds ASN objects in scan): asn_to_cidrs consumes ASN inputs and builds CIDRs only.
ENRICHERS = (
    ("flowsint-enrichers/src/flowsint_enrichers/ip/to_asn.py", True),
    ("flowsint-enrichers/src/flowsint_enrichers/domain/to_asn.py", True),
    ("flowsint-enrichers/src/flowsint_enrichers/organization/to_asn.py", True),
    ("flowsint-enrichers/src/flowsint_enrichers/asn/to_cidrs.py", False),
)

SKIP = """        if not api_key:
            Logger.error(
                self.sketch_id,
                {
                    "message": "[ASNMAP] PDCP_API_KEY is not set; skipping. asnmap needs a free "
                    "ProjectDiscovery Cloud API key (https://cloud.projectdiscovery.io). "
                    "Add it to the vault as PDCP_API_KEY or set it on the container."
                },
            )
            return []
"""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"patch_asnmap.py: {message}")


def _replace_once(s: str, anchor: str, new: str, where: str) -> str:
    _require(s.count(anchor) == 1, f"upstream {where} changed; review this patch")
    return s.replace(anchor, new)


def patch(root: pathlib.Path) -> None:
    for rel, builds_asn in ENRICHERS:
        p = root / rel
        s = p.read_text()
        _require(
            "PDCP_API_KEY is not set; skipping" not in s, f"already patched: {rel}"
        )
        s = _replace_once(
            s,
            "    @classmethod\n    def required_params(cls) -> bool:\n        return True\n",
            "    @classmethod\n    def required_params(cls) -> bool:\n        return False\n",
            rel,
        )
        s = _replace_once(
            s,
            '                "description": "The ProjectDiscovery Cloud Platform API key for asnmap.",\n'
            '                "required": True,\n',
            '                "description": "ProjectDiscovery Cloud Platform API key for asnmap '
            "(free at https://cloud.projectdiscovery.io). Optional: without it the enricher "
            'skips with a clear message.",\n'
            '                "required": False,\n',
            rel,
        )
        s = _replace_once(
            s,
            "        asnmap = AsnmapTool()\n\n"
            "        # Retrieve API key from vault or environment\n"
            '        api_key = self.get_secret("PDCP_API_KEY", os.getenv("PDCP_API_KEY"))\n',
            "        # Retrieve API key from vault or environment\n"
            '        api_key = self.get_secret("PDCP_API_KEY", os.getenv("PDCP_API_KEY"))\n'
            + SKIP
            + "\n        asnmap = AsnmapTool()\n",
            rel,
        )
        if "asn = ASN(" in s:
            # ASN requires asn_str; upstream passes number= only, so every keyed lookup fails validation.
            s = _replace_once(
                s,
                "                    asn = ASN(\n                        number=asn_number,\n",
                "                    asn = ASN(\n"
                '                        asn_str=f"AS{asn_number}",\n'
                "                        number=asn_number,\n",
                rel,
            )
        elif builds_asn:
            # Never skip the asn_str fix silently: this file is expected to build ASN objects.
            raise SystemExit(
                f"patch_asnmap.py: upstream {rel} changed; expected ASN construction not found; "
                "review this patch"
            )
        p.write_text(s)
        print("patched", p)

    rel = "flowsint-enrichers/src/tools/network/asnmap.py"
    p = root / rel
    s = p.read_text()
    _require("asnmap requires PDCP_API_KEY" not in s, f"already patched: {rel}")
    s = _replace_once(s, "import json\n", "import json\nimport os\n", rel)
    s = _replace_once(
        s,
        "        flag = flags[type]\n\n        # Prepare environment variables\n",
        "        flag = flags[type]\n\n"
        "        if not api_key:\n"
        '            api_key = os.environ.get("PDCP_API_KEY")\n'
        "        if not api_key:\n"
        "            raise RuntimeError(\n"
        '                "asnmap requires PDCP_API_KEY (free at https://cloud.projectdiscovery.io); "\n'
        '                "set it in the vault or environment"\n'
        "            )\n\n"
        "        # Prepare environment variables\n",
        rel,
    )
    p.write_text(s)
    print("patched", p)


if __name__ == "__main__":
    patch(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/app"))
