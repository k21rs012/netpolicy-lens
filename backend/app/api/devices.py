from __future__ import annotations

from fastapi import APIRouter, HTTPException
from ..services.snapshots import configs


router = APIRouter()


@router.get("/api/devices")
def devices(snapshot_id: str | None = None):
    cfgs, resolved = configs(snapshot_id)
    return {"snapshot_id": resolved, "items": [{**c.device.model_dump(), "counts": c.counts()} for c in cfgs]}


@router.get("/api/devices/{device_id}")
def device_detail(device_id: str, snapshot_id: str | None = None):
    cfgs, _ = configs(snapshot_id)
    if cfg := next((c for c in cfgs if c.device.id == device_id), None): return cfg
    raise HTTPException(404, "Device not found")
