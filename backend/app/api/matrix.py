from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query
from ..services.matrix import matrix_data


router = APIRouter()


@router.get("/api/matrix")
def matrix(snapshot_id: str | None = None, protocol: str | None = None,
           port: int | None = Query(None, ge=0, le=65535),
           limit: int | None = Query(None, ge=1, le=50),
           source_ids: list[str] | None = Query(None, max_length=50),
           destination_ids: list[str] | None = Query(None, max_length=50),
           ip_version: int | None = None):
    return matrix_data(snapshot_id, protocol, port, ip_version=ip_version, limit=limit, source_ids=source_ids, destination_ids=destination_ids)


@router.get("/api/matrix/{src}/{dst}")
def matrix_detail(src: str, dst: str, snapshot_id: str | None = None,
                  protocol: str | None = None, port: int | None = Query(None, ge=0, le=65535),
                  ip_version: int | None = None):
    data = matrix_data(snapshot_id, protocol, port, src, dst, ip_version=ip_version)
    if cell := next((x for x in data["cells"] if x.source == src and x.destination == dst), None):
        return cell
    raise HTTPException(404, "Matrix cell not found")
