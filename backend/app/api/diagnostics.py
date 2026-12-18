from __future__ import annotations

from fastapi import APIRouter
from ..services.snapshots import configs


router = APIRouter()


@router.get("/api/parser/debug")
def parser_debug(snapshot_id: str | None = None):
    cfgs, resolved = configs(snapshot_id); return {"snapshot_id": resolved, "items": cfgs}


@router.get("/api/parser/warnings")
def parser_warnings(snapshot_id: str | None = None, device: str | None = None):
    cfgs, resolved = configs(snapshot_id)
    items = [
        {**warning.model_dump(), "kind": kind}
        for config in cfgs
        for kind, warnings in (("warning", config.warnings), ("unsupported", config.unsupported))
        for warning in warnings
        if not device or warning.device == device
    ]
    return {"snapshot_id": resolved, "items": items, "count": len(items)}
