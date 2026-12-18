"""Authored multi-vendor contracts exercise real APIs against a fresh database."""
import importlib.util
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from app import dependencies, main
from app.storage import SnapshotStore

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('lab_validate', ROOT / 'lab/validate.py')
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


@pytest.mark.parametrize('scenario', sorted(path.name for path in lab.SCENARIOS.iterdir() if path.is_dir()))
def test_authored_contract(scenario, tmp_path, monkeypatch):
    monkeypatch.setattr(dependencies, 'store', SnapshotStore(str(tmp_path / 'acceptance.db')))
    result = lab.validate_scenario(TestClient(main.app), lab.SCENARIOS / scenario)
    assert result['status'] == 'passed'


def test_native_routeros_exports_match_recorded_packet_observations(tmp_path, monkeypatch):
    # This replays captured evidence; it does not boot a VM during pytest.
    monkeypatch.setattr(dependencies, 'store', SnapshotStore(str(tmp_path / 'native.db')))
    result = lab.validate_native(TestClient(main.app), ROOT / 'lab/evidence/routeros')
    assert result['native_checks'] == 6


def test_native_dual_stack_ecmp_exports_match_all_recorded_flows(tmp_path, monkeypatch):
    monkeypatch.setattr(dependencies, 'store', SnapshotStore(str(tmp_path / 'ecmp.db')))
    result = lab.validate_native_ecmp(TestClient(main.app), ROOT / 'lab/evidence/routeros-ecmp')
    assert result['native_checks'] == 8
    assert result['flow_checks'] == 256


@pytest.mark.parametrize('damage', ['export', 'missing_case', 'false_handshake'])
def test_native_ecmp_rejects_inconsistent_evidence(damage, tmp_path, monkeypatch):
    import json
    import shutil
    evidence = tmp_path / 'evidence'
    shutil.copytree(ROOT / 'lab/evidence/routeros-ecmp', evidence)
    report = evidence / 'native.json'
    native = json.loads(report.read_text())
    if damage == 'export':
        with (evidence / 'before/chr0.rsc').open('a') as stream:
            stream.write('# changed\n')
    elif damage == 'missing_case':
        native['checks'].pop()
    else:
        native['checks'][0]['flows'][0]['handshake'] = False
    report.write_text(json.dumps(native))
    monkeypatch.setattr(dependencies, 'store', SnapshotStore(str(tmp_path / 'ecmp.db')))
    with pytest.raises(AssertionError):
        lab.validate_native_ecmp(TestClient(main.app), evidence)
