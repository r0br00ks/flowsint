"""Disable ip_to_fraudscore until the account's Scamalytics API host is configured.

Scamalytics assigns each account a numbered API node (api11, api12, ...); a guessed host 404s.
The public docs page (scamalytics.com/ip/api/docs) now 404s itself, so the correct host cannot
be found from public docs — it is only shown inside the account. Upstream's configurable-host
fix still guessed "api12" by default. This patch removes the guess: without an explicit
SCAMLYTICS_API_HOST (vault or environment) the enricher logs one clear "disabled" message and
returns nothing; a 404 while configured points at the host setting. Also declares
SCAMLYTICS_API_HOST in the params schema so the vault path actually resolves it.

Anchor checks fail loudly with SystemExit (a bare assert is stripped under ``python -O``)
whenever the upstream source has drifted. NOTE: the repo vendors 1.2.11 while Dockerfile.api
pins the ghcr.io/reconurge/flowsint-api:1.2.13 image; the anchors are verified against the
vendored sources only, and the build re-verifies them against the image — if the file changed
between those tags the build fails here, which is the intended tripwire. Re-check the anchors
on any version bump.
"""

import pathlib
import sys

REL = "flowsint-enrichers/src/flowsint_enrichers/ip/to_fraudscore.py"


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"patch_fraudscore.py: {message}")


HOST_BLOCK = """        # Scamalytics assigns each account a numbered API node (api11, api12, ...). The public
        # docs page is gone and the right node is account-specific, so there is no safe default:
        # without an explicit host this enricher stays disabled with a clear message.
        api_host = self.get_secret(
            "SCAMLYTICS_API_HOST", os.getenv("SCAMLYTICS_API_HOST")
        )
        if not api_host:
            Logger.error(
                self.sketch_id,
                {
                    "message": "(IpToFraudScore) Disabled: set SCAMLYTICS_API_HOST (vault or "
                    "environment) to the API node assigned to your Scamalytics account "
                    "(api11, api12, ...; see your account's API documentation), then run again."
                },
            )
            return []
"""

NOT_OK_BLOCK = """                if api_request.status_code != 200:
                    hint = (
                        " HTTP 404 means this host is not the API node assigned to the account;"
                        " set SCAMLYTICS_API_HOST to the host from your Scamalytics API documentation."
                        if api_request.status_code == 404
                        else ""
                    )
                    Logger.error(
                        self.sketch_id,
                        {
                            "message": f"(IpToFraudScore) Enricher failed for the IP address: '{ip.address}': {api_request.text}{hint}"
                        },
                    )
                    continue
"""


def _replace_once(s: str, anchor: str, new: str) -> str:
    _require(
        s.count(anchor) == 1, "upstream to_fraudscore.py changed; review this patch"
    )
    return s.replace(anchor, new)


def patch(root: pathlib.Path) -> None:
    p = root / REL
    s = p.read_text()
    _require("Disabled: set SCAMLYTICS_API_HOST" not in s, "already patched")
    s = _replace_once(
        s,
        '    """[Scamalytics] Get fraud score for an IP address."""',
        '    """[Scamalytics] Get fraud score for an IP address. Disabled until '
        'SCAMLYTICS_API_HOST is set to your account\'s API node."""',
    )
    s = _replace_once(
        s,
        "            {\n"
        '                "name": "SCAMLYTICS_API_KEY",\n'
        '                "type": "vaultSecret",\n'
        '                "description": "The Scamalytics API key for IP-based lookups.",\n'
        '                "required": True,\n'
        "            },\n"
        "        ]",
        "            {\n"
        '                "name": "SCAMLYTICS_API_KEY",\n'
        '                "type": "vaultSecret",\n'
        '                "description": "The Scamalytics API key for IP-based lookups.",\n'
        '                "required": True,\n'
        "            },\n"
        "            {\n"
        '                "name": "SCAMLYTICS_API_HOST",\n'
        '                "type": "vaultSecret",\n'
        '                "description": "Your account\'s assigned Scamalytics API node '
        '(e.g. api11). Required to enable this enricher.",\n'
        '                "required": False,\n'
        "            },\n"
        "        ]",
    )
    s = _replace_once(
        s,
        "        # Scamalytics assigns each account a numbered API node (api11, api12,\n"
        "        # ...); a hardcoded host 404s for every account that is not on it.\n"
        "        api_host = self.get_secret(\n"
        '            "SCAMLYTICS_API_HOST", os.getenv("SCAMLYTICS_API_HOST", "api12")\n'
        "        )\n",
        HOST_BLOCK,
    )
    s = _replace_once(
        s,
        "                if api_request.status_code != 200:\n"
        "                    Logger.error(\n"
        "                        self.sketch_id,\n"
        "                        {\n"
        '                            "message": f"(IpToFraudScore) Enricher failed for the IP address: \'{ip.address}\': {api_request.text}"\n'
        "                        },\n"
        "                    )\n"
        "                    continue\n",
        NOT_OK_BLOCK,
    )
    p.write_text(s)
    print("patched", p)


if __name__ == "__main__":
    patch(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/app"))
