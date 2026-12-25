"""Mount /api/images in flowsint-api/app/main.py for authenticated photo uploads.

Fails the build loudly (SystemExit — python -O safe) if upstream main.py drifts.
"""

import pathlib
import sys

ANCHOR = '''app.include_router(
    tool_requests_router,
    prefix="/api/tool-requests",
    tags=["tool-requests"],
)'''

ADDITION = '''
from app.image_upload import router as image_upload_router

app.include_router(
    image_upload_router,
    prefix="/api/images",
    tags=["images"],
)'''


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"patch_image_upload.py: {message}")


def patch(root: pathlib.Path) -> None:
    p = root / "flowsint-api/app/main.py"
    s = p.read_text()
    _require("image_upload_router" not in s, "already patched")
    _require(s.count(ANCHOR) == 1, "patch_tool_requests.py must run before patch_image_upload.py")
    p.write_text(s.replace(ANCHOR, ANCHOR + ADDITION, 1))
    print("patched", p)


if __name__ == "__main__":
    patch(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/app"))
