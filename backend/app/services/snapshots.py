from __future__ import annotations

from fastapi import HTTPException
from .. import dependencies as deps


def configs(snapshot_id: str | None):
    resolved = snapshot_id or deps.store.latest_id()
    if not resolved: return [], None
    if deps.store.get(resolved) is None:
        raise HTTPException(404, "Snapshot not found")
    return deps.store.load(resolved), resolved
