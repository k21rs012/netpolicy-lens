from __future__ import annotations

from fastapi import APIRouter, File, Form, HTTPException, Response, UploadFile
from pydantic import BaseModel, Field, field_validator
from ..snapshot_backup import BackupInvalid, decode_backup, encode_backup
from .. import dependencies as deps


router = APIRouter()


@router.get("/api/snapshots")
def snapshots(): return deps.store.list()


class SnapshotRename(BaseModel):
    name: str = Field(min_length=1, max_length=128)

    @field_validator("name", mode="before")
    @classmethod
    def trim_name(cls, name: str) -> str:
        if not isinstance(name, str):
            raise ValueError("Snapshot名は文字列で指定してください")
        name = name.strip()
        if not name:
            raise ValueError("Snapshot名を入力してください")
        return name


@router.patch("/api/snapshots/{snapshot_id}")
def rename_snapshot(snapshot_id: str, payload: SnapshotRename):
    if not deps.store.rename(snapshot_id, payload.name):
        raise HTTPException(404, "Snapshot not found")
    return deps.store.get(snapshot_id)


@router.delete("/api/snapshots/{snapshot_id}", status_code=204)
def delete_snapshot(snapshot_id: str):
    if not deps.store.delete(snapshot_id):
        raise HTTPException(404, "Snapshot not found")
    deps.matrix_cache.discard_store(deps.store)
    return Response(status_code=204)


def _read_backup(file: UploadFile):
    data = file.file.read(deps.MAX_BACKUP_BYTES + 1)
    if len(data) > deps.MAX_BACKUP_BYTES:
        raise HTTPException(413, "バックアップは50 MiB以下にしてください")
    try:
        return decode_backup(data)
    except BackupInvalid as exc:
        raise HTTPException(422, str(exc)) from exc


@router.get("/api/snapshots/{snapshot_id}/backup")
def export_snapshot(snapshot_id: str):
    saved = deps.store.backup(snapshot_id)
    if saved is None:
        raise HTTPException(404, "Snapshot not found")
    try:
        data = encode_backup(*saved)
    except BackupInvalid as exc:
        raise HTTPException(422, str(exc)) from exc
    return Response(data, media_type="application/json", headers={
        "Content-Disposition": f'attachment; filename="snapshot-{snapshot_id}.netpolicy.json"',
        "Cache-Control": "no-store",
    })


@router.post("/api/snapshots/restore/preview")
def preview_snapshot_restore(file: UploadFile = File(...)):
    backup = _read_backup(file)
    return {"snapshot": backup.snapshot, "suggested_name": (backup.snapshot.name[:124] + "（復元）")}


@router.post("/api/snapshots/restore", status_code=201)
def restore_snapshot(file: UploadFile = File(...), name: str | None = Form(None, max_length=128)):
    backup = _read_backup(file)
    restored_name = name.strip() if name is not None else backup.snapshot.name[:124] + "（復元）"
    if not restored_name:
        raise HTTPException(422, "Snapshot名を入力してください")
    origin = backup.snapshot.model_dump(include={"id", "name", "created_at", "parser_version"})
    snapshot_id = deps.store.create(restored_name, [(item.source_file, item.raw_config, item.canonical) for item in backup.configs],
                               parser_version=backup.snapshot.parser_version, restored_from=origin)
    return deps.store.get(snapshot_id)
