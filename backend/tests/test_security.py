import sqlite3

from fastapi.testclient import TestClient

from app import dependencies, main
from app.models import ParserWarning
from app.parsers import ParserRegistry
from app.sample import SAMPLES
from app.security import mask_config
from app.storage import SnapshotStore


def test_mask_config_preserves_command_but_removes_credentials():
    raw = """enable secret 9 supersecret
username admin password 7 hiddenvalue
snmp-server community public RO
set password fortipass
interface Vlan10"""
    masked = mask_config(raw)
    assert "supersecret" not in masked
    assert "hiddenvalue" not in masked
    assert " public " not in masked
    assert "fortipass" not in masked
    assert masked.count("<masked>") == 4
    assert "interface Vlan10" in masked


def test_snapshot_masks_raw_trace_and_warning_and_exposes_warning_api(tmp_path):
    raw = SAMPLES["cisco01.conf"] + "\nenable secret 9 supersecret\n"
    config = ParserRegistry.parse(raw, "secure.conf")[0]
    config.policies[0].trace.raw_config = "username admin secret trace-secret"
    config.warnings.append(ParserWarning(device=config.device.id, line=99,
        config="snmp-server community private RW", reason="test warning", parser="cisco_iosxe"))
    store = SnapshotStore(str(tmp_path / "secure.db"))
    snapshot_id = store.create("secure", [("secure.conf", raw, config)])

    with sqlite3.connect(store.path) as connection:
        raw_saved, canonical = connection.execute(
            "SELECT raw_config, canonical_json FROM configs WHERE snapshot_id=?", (snapshot_id,)
        ).fetchone()
    for secret in ("supersecret", "trace-secret", "private"):
        assert secret not in raw_saved + canonical
    assert raw_saved.count("<masked>") == 1

    dependencies.store = store
    response = TestClient(main.app).get(f"/api/parser/warnings?snapshot_id={snapshot_id}")
    assert response.status_code == 200
    assert response.json()["count"] == 1
    assert response.json()["items"][0]["config"] == "snmp-server community <masked> RW"


def test_allied_privileged_user_and_snmp_destination_credentials_are_masked(tmp_path):
    raw = """! AlliedWare Plus
hostname mask-test
username operator privilege 15 password 8 synthetic-password-hash
snmp-server community synthetic-community 10
snmp-server host 192.0.2.10 version 2c synthetic-community
"""
    config = ParserRegistry.parse(raw, "synthetic.conf")[0]
    store = SnapshotStore(str(tmp_path / "allied-mask.db"))
    snapshot_id = store.create("mask-test", [("synthetic.conf", raw, config)])
    with sqlite3.connect(store.path) as connection:
        saved = connection.execute("SELECT raw_config FROM configs WHERE snapshot_id=?", (snapshot_id,)).fetchone()[0]
    assert "synthetic-password-hash" not in saved
    assert "synthetic-community" not in saved
    assert saved.count("<masked>") == 3
