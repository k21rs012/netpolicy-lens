from __future__ import annotations

from fastapi import APIRouter
from ..services.snapshots import configs


router = APIRouter()


@router.get("/api/policies")
def policies(snapshot_id: str | None = None, action: str | None = None, protocol: str | None = None, q: str | None = None):
    cfgs, resolved = configs(snapshot_id); items = [p for c in cfgs for p in c.policies]
    if action: items = [p for p in items if p.action == action]
    if protocol: items = [p for p in items if protocol.lower() in p.protocol]
    if q: items = [p for p in items if q.lower() in p.model_dump_json().lower()]
    return {"snapshot_id": resolved, "items": items}
