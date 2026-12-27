from __future__ import annotations

from fastapi import APIRouter, File, Form, UploadFile
from ..parsers import ParserRegistry
from ..sample import SAMPLES
from ..services.imports import items_from_uploads, import_items
from .. import dependencies as deps


router = APIRouter()


@router.get("/api/parser/capabilities")
def capabilities():
    return [capability.model_dump() for capability in ParserRegistry.capabilities()]


@router.post("/api/configs/detect")
async def detect(file: UploadFile = File(...)):
    text = (await file.read()).decode("utf-8", errors="replace")
    return [{"parser_id": x.parser_id, "confidence": round(x.confidence, 2)} for x in ParserRegistry.detect(text)]


@router.post("/api/configs/preview")
def preview_configs(files: list[UploadFile] = File(...)):
    items = []
    for filename, raw in items_from_uploads(files):
        ranked = ParserRegistry.detect(raw)
        candidates = [{"parser_id": item.parser_id, "confidence": round(item.confidence, 2)}
                      for item in ranked[:3]]
        # Use the same rounded percentages as the preview, including ties.
        scores = [round(item.confidence * 100) for item in ranked[:2]]
        close = len(scores) == 2 and scores[0] - scores[1] <= 5
        items.append({"source_file": filename, "detected": candidates[0] if candidates else None,
                      "candidates": candidates, "needs_confirmation": not scores or scores[0] < 50 or close})
    return {"items": items}


@router.post("/api/configs/import")
def import_configs(files: list[UploadFile] = File(...), snapshot_name: str | None = Form(None),
                   parser_id: str | None = Form(None), parser_ids: str | None = Form(None),
                   sites: str | None = Form(None)):
    return import_items(files, snapshot_name, parser_id, parser_ids, sites)


@router.post("/api/sample/load")
def load_sample():
    parsed = [(name, raw, ParserRegistry.parse(raw, name)[0]) for name, raw in SAMPLES.items()]
    snapshot_id = deps.store.create("sample-network", parsed)
    return {"snapshot_id": snapshot_id, "imported": len(parsed)}
