from __future__ import annotations

from fastapi import HTTPException
from fastapi.encoders import jsonable_encoder
from ..analyzer import build_matrix
from ..matrix_query import build_query_matrix, normalize_query
from .snapshots import configs
from .. import dependencies as deps


def matrix_data(snapshot_id: str | None, protocol: str | None, port: int | None,
                source: str | None = None, destination: str | None = None,
                *, ip_version: int | None = None, limit: int | None = None, source_ids: list[str] | None = None,
                destination_ids: list[str] | None = None):
    try:
        protocol = normalize_query(protocol, port, ip_version)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    resolved = snapshot_id or deps.store.latest_id()
    windowed = limit is not None or source_ids is not None or destination_ids is not None
    cache_key = (deps.store, resolved, protocol, port, ip_version, limit, source, destination,
                 tuple(source_ids) if source_ids is not None else None,
                 tuple(destination_ids) if destination_ids is not None else None)
    if resolved is not None and deps.store.get(resolved) is None:
        raise HTTPException(404, "Snapshot not found")
    if windowed and resolved is not None and (cached := deps.matrix_cache.get(cache_key)) is not None:
        return cached
    cfgs, resolved = configs(resolved)
    segments = [s for c in cfgs for s in c.segments]
    ids = [s.id for s in segments]
    if source is not None:
        source_ids = [source]
    if destination is not None:
        destination_ids = [destination]
    if windowed:
        if any(value not in ids for value in (source_ids or []) + (destination_ids or [])):
            raise HTTPException(422, "Unknown segment in matrix window")
        source_ids = list(dict.fromkeys(source_ids)) if source_ids is not None else ids[:limit or 25]
        destination_ids = list(dict.fromkeys(destination_ids)) if destination_ids is not None else ids[:limit or 25]
    conditioned = protocol is not None or port is not None or ip_version is not None
    cells = (build_query_matrix(cfgs, protocol, port, ip_version=ip_version, source_ids=source_ids, destination_ids=destination_ids) if conditioned
             else build_matrix(cfgs, source_ids, destination_ids))
    result = {"snapshot_id": resolved, "evaluation": "path" if conditioned else "policy_summary",
              "protocol": protocol, "port": port, "ip_version": ip_version, "segments": segments, "cells": cells}
    if windowed:
        result["window"] = {"source_ids": source_ids, "destination_ids": destination_ids,
                            "total_cells": len(ids) ** 2, "complete": len(source_ids) == len(ids) and len(destination_ids) == len(ids)}
    if windowed and resolved is not None:
        deps.matrix_cache.put(cache_key, jsonable_encoder(result))
    return result
