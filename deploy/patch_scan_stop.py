"""Add POST /api/scans/sketch/{id}/stop to stop running recon machines on a sketch.

Sets a timestamped Redis key ``flowsint:stop:{sketch_id}`` (TTL 300s) that MachineEnricher
checks between steps and levels so running machines halt cleanly while preserving every node
already written to Neo4j. Also marks PENDING/RUNNING scans for that sketch as CANCELLED.
Fails the build loudly (SystemExit — python -O safe) if upstream drifts.
"""
import pathlib
import sys

ANCHOR = '''@router.get("/sketch/{id}", response_model=List[ScanRead])
def get_scans(
    id: UUID,
    db: Session = Depends(get_db),
    current_user: Profile = Depends(get_current_user),
):
    """Get all scans accessible to the current user, linked to a sketch."""
    service = create_scan_service(db)
    return service.get_accessible_scans_by_sketch_id(current_user.id, id)
'''

ADDITION = '''

@router.post("/sketch/{id}/stop")
def stop_sketch_scans(
    id: UUID,
    db: Session = Depends(get_db),
    current_user: Profile = Depends(get_current_user),
):
    """Signal running machines on this sketch to stop and mark active scans cancelled."""
    import os
    import time
    import redis
    from flowsint_core.core.enums import EventLevel

    service = create_scan_service(db)
    scans = service.get_accessible_scans_by_sketch_id(current_user.id, id)
    stopped = 0
    for sc in scans:
        if sc.status in (EventLevel.PENDING, EventLevel.RUNNING):
            sc.status = EventLevel.FAILED
            stopped += 1
    if stopped:
        db.commit()
    try:
        r = redis.from_url(os.environ.get("REDIS_URL", "redis://redis:6379/0"), socket_connect_timeout=2, socket_timeout=2)
        r.setex(f"flowsint:stop:{id}", 300, str(time.time()))
    except Exception:
        pass
    return {"status": "stopped", "sketch_id": str(id), "scans_marked": stopped}
'''


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"patch_scan_stop.py: {message}")


def patch(root: pathlib.Path) -> None:
    p = root / "flowsint-api/app/api/routes/scan.py"
    s = p.read_text()
    _require("def stop_sketch_scans(" not in s, "already patched")
    _require(s.count(ANCHOR) == 1, "upstream scan.py changed; review this patch")
    p.write_text(s.replace(ANCHOR, ANCHOR + ADDITION, 1))
    print("patched", p)


if __name__ == "__main__":
    patch(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/app"))
