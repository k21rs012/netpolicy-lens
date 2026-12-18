from __future__ import annotations

from fastapi import HTTPException
from fastapi.encoders import jsonable_encoder
from ..matrix_query import MatrixQuery, normalize_query
from .snapshots import configs
from .. import dependencies as deps


def validated_query(protocol: str | None, port: int | None, ip_version: int | None) -> MatrixQuery:
    try:
        return MatrixQuery(normalize_query(protocol, port, ip_version), port, ip_version)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


def matrix_data(snapshot_id: str | None, protocol: str | None, port: int | None,
                source: str | None = None, destination: str | None = None,
                *, ip_version: int | None = None, limit: int | None = None, source_ids: list[str] | None = None,
                destination_ids: list[str] | None = None):
    query = validated_query(protocol, port, ip_version)
    resolved = snapshot_id or deps.store.latest_id()
    windowed = limit is not None or source_ids is not None or destination_ids is not None
    cache_key = (deps.store, resolved, query, limit, source, destination,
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
    cells = query.cells(cfgs, source_ids, destination_ids)
    result = {"snapshot_id": resolved, "evaluation": query.evaluation,
              "protocol": query.protocol, "port": port, "ip_version": ip_version, "segments": segments, "cells": cells}
    if windowed:
        result["window"] = {"source_ids": source_ids, "destination_ids": destination_ids,
                            "total_cells": len(ids) ** 2, "complete": len(source_ids) == len(ids) and len(destination_ids) == len(ids)}
    if windowed and resolved is not None:
        deps.matrix_cache.put(cache_key, jsonable_encoder(result))
    return result
