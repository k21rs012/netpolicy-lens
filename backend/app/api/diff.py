from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query
from ..matrix_query import normalize_query
from ..diff import compare_snapshots
from .. import dependencies as deps


router = APIRouter()


@router.get("/api/diff")
def snapshot_diff(before: str | None = None, after: str | None = None,
                  protocol: str | None = None, port: int | None = Query(None, ge=0, le=65535),
                  ip_version: int | None = None):
    try:
        protocol = normalize_query(protocol, port, ip_version)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    available = deps.store.list()
    if not before or not after:
        if len(available) < 2:
            raise HTTPException(422, "比較には2つ以上のSnapshotが必要です")
        after = after or available[0]["id"]
        before = before or next((x["id"] for x in available if x["id"] != after), None)
    before_meta, after_meta = deps.store.get(before), deps.store.get(after)
    if not before_meta or not after_meta:
        raise HTTPException(404, "Snapshot not found")
    if before == after:
        raise HTTPException(422, "異なるSnapshotを選択してください")
    result = compare_snapshots(deps.store.load(before), deps.store.load(after), protocol, port, ip_version)
    return {"before": before_meta, "after": after_meta, **result}
