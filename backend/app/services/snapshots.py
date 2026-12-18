from __future__ import annotations

from fastapi import HTTPException
from .. import dependencies as deps


def resolve_snapshot(snapshot_id: str | None) -> str | None:
    resolved = snapshot_id or deps.store.latest_id()
    if resolved and deps.store.get(resolved) is None:
        raise HTTPException(404, "Snapshot not found")
    return resolved


def configs(snapshot_id: str | None):
    resolved = resolve_snapshot(snapshot_id)
    return (deps.store.load(resolved) if resolved else []), resolved
