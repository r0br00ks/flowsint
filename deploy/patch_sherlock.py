"""Raise Sherlock's hardcoded 100s timeout and keep partial results when it trips.

Upstream kills the run at 100s and throws away everything Sherlock already found. The patched
scan reads SHERLOCK_TIMEOUT (seconds, default 300) from the environment and, on timeout, parses
whatever Sherlock already wrote to its output file instead of discarding it. Sherlock writes
findings incrementally, so a timed-out run still yields the accounts found so far.

Anchor checks fail loudly with SystemExit (a bare assert is stripped under ``python -O``)
whenever the upstream source has drifted. NOTE: the repo vendors 1.2.11 while Dockerfile.api
pins the ghcr.io/reconurge/flowsint-api:1.2.13 image; the anchors are verified against the
vendored sources only, and the build re-verifies them against the image — if the file changed
between those tags the build fails here, which is the intended tripwire. Re-check the anchors
on any version bump.
"""

import pathlib
import sys

REL = "flowsint-enrichers/src/flowsint_enrichers/social/to_sherlock.py"


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"patch_sherlock.py: {message}")


NEW_SCAN = '''    async def scan(self, data: List[InputType]) -> List[OutputType]:
        """Run Sherlock per username. Timeout comes from SHERLOCK_TIMEOUT (default 300s);
        a timed-out run keeps the accounts Sherlock already wrote to its output file."""
        results: List[OutputType] = []
        timeout = self._timeout_seconds()

        for username in data:
            output_file = Path(f"/tmp/sherlock_{username.value}.txt")
            timed_out = False
            try:
                result = subprocess.run(
                    ["sherlock", username.value, "-o", str(output_file)],
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
                if result.returncode != 0:
                    Logger.error(
                        self.sketch_id,
                        {
                            "message": f"Sherlock failed for {username.value}: {result.stderr.strip()}"
                        },
                    )
                    continue
            except subprocess.TimeoutExpired:
                timed_out = True
                Logger.warn(
                    self.sketch_id,
                    {
                        "message": f"Sherlock scan for {username.value} timed out after {timeout}s; keeping partial results."
                    },
                )
            except Exception as e:
                Logger.error(
                    self.sketch_id,
                    {
                        "message": f"Unexpected error in Sherlock scan for {username.value}: {str(e)}"
                    },
                )
                continue

            if not output_file.exists():
                if not timed_out:
                    Logger.error(
                        self.sketch_id,
                        {
                            "message": f"Sherlock did not produce any output file for {username.value}."
                        },
                    )
                continue

            for platform, url in self._parse_output_file(output_file).items():
                results.append(
                    SocialAccount(
                        username=username, platform=platform, profile_url=url
                    )
                )

        return results

    @staticmethod
    def _timeout_seconds() -> int:
        """SHERLOCK_TIMEOUT in seconds; unset, invalid or non-positive falls back to 300."""
        try:
            value = int(os.environ.get("SHERLOCK_TIMEOUT", ""))
        except ValueError:
            return 300
        return value if value > 0 else 300

    @staticmethod
    def _parse_output_file(output_file: Path) -> Dict[str, str]:
        found_accounts: Dict[str, str] = {}
        with open(output_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and line.startswith("http"):
                    platform = line.split("/")[2]  # Example: twitter.com
                    found_accounts[platform] = line
        return found_accounts

'''


def patch(root: pathlib.Path) -> None:
    p = root / REL
    s = p.read_text()
    _require("SHERLOCK_TIMEOUT" not in s, "already patched")
    _require(
        s.count("import subprocess\n") == 1,
        "upstream to_sherlock.py changed; review this patch",
    )
    s = s.replace("import subprocess\n", "import os\nimport subprocess\n", 1)
    _require(
        s.count("from typing import List\n") == 1,
        "upstream to_sherlock.py changed; review this patch",
    )
    s = s.replace("from typing import List\n", "from typing import Dict, List\n", 1)
    start = "    async def scan(self, data: List[InputType]) -> List[OutputType]:\n"
    end = "    def postprocess(\n"
    _require(
        s.count(start) == 1 and s.count(end) == 1,
        "upstream to_sherlock.py changed; review this patch",
    )
    i, j = s.index(start), s.index(end)
    _require(i < j, "upstream to_sherlock.py changed; review this patch")
    s = s[:i] + NEW_SCAN + s[j:]
    p.write_text(s)
    print("patched", p)


if __name__ == "__main__":
    patch(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/app"))
