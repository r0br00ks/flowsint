"""Make the asnmap enrichers fall back gracefully when PDCP_API_KEY is absent.

asnmap v1.2.0 refuses every lookup without a ProjectDiscovery Cloud key (ErrUnAuthorized in
libs/client.go), and upstream declares the key required, so a missing key aborts the whole run
in async_init before scan() is reached. This patch makes the key optional in the four asnmap
enrichers: without it they log one clear message and skip. The tool wrapper also falls back to
the environment and raises a clear error instead of launching a binary guaranteed to fail.

Also fixes ASN construction in the three enrichers that build ASN objects: upstream passes
number= only, but the ASN type requires asn_str, so every keyed lookup died in validation.
Fails the build loudly if upstream changes the anchor lines.
"""
import pathlib
import sys

ENRICHERS = (
    "flowsint-enrichers/src/flowsint_enrichers/ip/to_asn.py",
    "flowsint-enrichers/src/flowsint_enrichers/domain/to_asn.py",
    "flowsint-enrichers/src/flowsint_enrichers/organization/to_asn.py",
    "flowsint-enrichers/src/flowsint_enrichers/asn/to_cidrs.py",
)

SKIP = '''        if not api_key:
            Logger.error(
                self.sketch_id,
                {
                    "message": "[ASNMAP] PDCP_API_KEY is not set; skipping. asnmap needs a free "
                    "ProjectDiscovery Cloud API key (https://cloud.projectdiscovery.io). "
                    "Add it to the vault as PDCP_API_KEY or set it on the container."
                },
            )
            return []
'''


def _replace_once(s: str, anchor: str, new: str, where: str) -> str:
    assert s.count(anchor) == 1, f"upstream {where} changed; review this patch"
    return s.replace(anchor, new)


def patch(root: pathlib.Path) -> None:
    for rel in ENRICHERS:
        p = root / rel
        s = p.read_text()
        assert "PDCP_API_KEY is not set; skipping" not in s, f"already patched: {rel}"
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
            '(free at https://cloud.projectdiscovery.io). Optional: without it the enricher '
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
        p.write_text(s)
        print("patched", p)

    rel = "flowsint-enrichers/src/tools/network/asnmap.py"
    p = root / rel
    s = p.read_text()
    assert "asnmap requires PDCP_API_KEY" not in s, f"already patched: {rel}"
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
