"""Authenticated image upload API for Visual / Photo OSINT.

Stores uploaded photo bytes in Flowsint's shared Redis (30-day TTL, max 12 MB) so Celery workers
can read ``flowsint://image/<id>`` directly even behind the Gluetun VPN without needing extra
Docker volumes or public exposure.
"""

import hashlib
import io
import json
import os
import time
from typing import Any, Dict

from fastapi import APIRouter, Depends, File, HTTPException, Response, UploadFile
from PIL import Image as PilImage

from app.api.deps import get_current_user
from flowsint_core.core.models import Profile

router = APIRouter()

MAX_UPLOAD_BYTES = 12 * 1024 * 1024
IMAGE_TTL_SECONDS = 30 * 24 * 3600  # 30 days


def _redis_raw():
    import redis

    return redis.from_url(
        os.environ.get("REDIS_URL", "redis://redis:6379/0"),
        socket_connect_timeout=3,
        socket_timeout=5,
        decode_responses=False,
    )


@router.post("/upload")
async def upload_image(
    file: UploadFile = File(...),
    current_user: Profile = Depends(get_current_user),
) -> Dict[str, Any]:
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="Empty file")
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Image exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit",
        )

    # Validate it is a real image readable by Pillow
    try:
        with PilImage.open(io.BytesIO(raw)) as img:
            fmt = (img.format or "JPEG").upper()
            width, height = img.size
    except Exception:
        raise HTTPException(status_code=400, detail="File is not a supported image")

    mime = (file.content_type or "").split(";")[0].strip().lower()
    if not mime.startswith("image/"):
        mime = f"image/{'jpeg' if fmt == 'JPG' else fmt.lower()}"

    sha256 = hashlib.sha256(raw).hexdigest()
    img_id = sha256[:16]
    filename = (file.filename or f"photo-{img_id}.{fmt.lower()}")[:180]
    meta = {
        "image_id": img_id,
        "filename": filename,
        "mime": mime,
        "size": len(raw),
        "width": width,
        "height": height,
        "sha256": sha256,
        "uploaded_at": int(time.time()),
        "uploaded_by": str(getattr(current_user, "email", None) or getattr(current_user, "id", "user")),
    }

    r = _redis_raw()
    r.setex(f"flowsint:img:{img_id}:bytes", IMAGE_TTL_SECONDS, raw)
    r.setex(f"flowsint:img:{img_id}:meta", IMAGE_TTL_SECONDS, json.dumps(meta).encode("utf-8"))

    return {
        **meta,
        "url": f"flowsint://image/{img_id}",
    }


@router.get("/{image_id}")
def get_uploaded_image(
    image_id: str,
    current_user: Profile = Depends(get_current_user),
) -> Response:
    if not image_id.isalnum() or len(image_id) > 32:
        raise HTTPException(status_code=400, detail="Invalid image id")
    r = _redis_raw()
    raw = r.get(f"flowsint:img:{image_id}:bytes")
    if not raw:
        raise HTTPException(status_code=404, detail="Image not found or expired")
    meta_raw = r.get(f"flowsint:img:{image_id}:meta")
    mime = "image/jpeg"
    if meta_raw:
        try:
            mime = json.loads(meta_raw.decode("utf-8")).get("mime") or mime
        except Exception:
            pass
    return Response(content=raw, media_type=mime)
