from __future__ import annotations

import io
import json
import zipfile
from datetime import datetime

from fastapi import HTTPException, UploadFile
from ..parsers import ParserRegistry
from .. import dependencies as deps


def items_from_uploads(files: list[UploadFile]) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    for upload in files:
        data = upload.file.read(deps.MAX_UPLOAD_BYTES + 1)
        if len(data) > deps.MAX_UPLOAD_BYTES:
            raise HTTPException(413, f"{upload.filename or 'upload'} exceeds the 20 MiB upload limit")
        if upload.filename and upload.filename.lower().endswith(".zip"):
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as archive:
                    members = [info for info in archive.infolist()
                               if not info.is_dir() and not info.filename.startswith("__MACOSX/")]
                    if len(items) + len(members) > deps.MAX_CONFIG_FILES:
                        raise HTTPException(413, f"archive exceeds the {deps.MAX_CONFIG_FILES} file limit")
                    if sum(info.file_size for info in members) > deps.MAX_ARCHIVE_BYTES:
                        raise HTTPException(413, "archive exceeds the 50 MiB expanded-size limit")
                    for info in members:
                        items.append((info.filename, archive.read(info).decode("utf-8", errors="replace")))
            except zipfile.BadZipFile as exc:
                raise HTTPException(422, f"invalid ZIP file: {upload.filename}") from exc
        else:
            items.append((upload.filename or "uploaded.conf", data.decode("utf-8", errors="replace")))
        if len(items) > deps.MAX_CONFIG_FILES:
            raise HTTPException(413, f"import exceeds the {deps.MAX_CONFIG_FILES} file limit")
    return items


def import_items(files, snapshot_name, parser_id, parser_ids, sites):
    try:
        overrides = json.loads(parser_ids) if parser_ids else {}
        site_map = json.loads(sites) if sites else {}
    except json.JSONDecodeError as exc:
        raise HTTPException(422, "parser_ids and sites must be JSON objects") from exc
    if not isinstance(overrides, dict) or not isinstance(site_map, dict):
        raise HTTPException(422, "parser_ids and sites must be JSON objects")
    parsed = []
    errors = []
    results = []
    for filename, raw in items_from_uploads(files):
        try:
            selected_parser = overrides.get(filename) or parser_id
            cfg, ranked = ParserRegistry.parse(raw, filename, selected_parser)
            cfg.device.site = (str(site_map[filename]).strip() or None) if filename in site_map else None
            parsed.append((filename, raw, cfg))
            results.append({"source_file": filename, "status": "imported", "parser_id": selected_parser or ranked[0].parser_id,
                            "confidence": cfg.device.confidence, "hostname": cfg.device.hostname})
        except Exception as exc:
            errors.append({"source_file": filename, "error": str(exc)})
            results.append({"source_file": filename, "status": "error", "error": str(exc)})
    if not parsed: raise HTTPException(422, detail={"message": "解析できる設定がありません", "errors": errors})
    snapshot_id = deps.store.create(snapshot_name or f"import-{datetime.now().strftime('%Y%m%d-%H%M%S')}", parsed)
    return {"snapshot_id": snapshot_id, "imported": [cfg.device.model_dump() for _, _, cfg in parsed],
            "errors": errors, "results": results}
