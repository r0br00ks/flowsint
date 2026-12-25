"""Mount /api/tool-requests in flowsint-api/app/main.py for Phase 3 self-expanding tool gap requests.

Fails the build loudly (SystemExit — python -O safe) if upstream main.py drifts.
"""

import pathlib
import sys

ANCHOR = '''app.include_router(
    enricher_templates.router,
    prefix="/api/enrichers/templates",
    tags=["enricher-templates"],
)'''

ADDITION = '''
from app.tool_requests import router as tool_requests_router

app.include_router(
    tool_requests_router,
    prefix="/api/tool-requests",
    tags=["tool-requests"],
)'''


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"patch_tool_requests.py: {message}")


def patch(root: pathlib.Path) -> None:
    p = root / "flowsint-api/app/main.py"
    s = p.read_text()
    _require("tool_requests_router" not in s, "already patched")
    _require(s.count(ANCHOR) == 1, "upstream main.py changed; review this patch")
    p.write_text(s.replace(ANCHOR, ANCHOR + ADDITION, 1))
    print("patched", p)


if __name__ == "__main__":
    patch(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/app"))
