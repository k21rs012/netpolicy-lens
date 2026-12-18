"""Cross-layer contract for the checked-in lab fixtures only."""
import json
from pathlib import Path

import pytest
from fastapi.encoders import jsonable_encoder

from app.diff import compare_snapshots
from app.matrix_query import build_query_matrix
from app.parsers import ParserRegistry
from app.reachability import analyze_reachability

LAB = Path(__file__).resolve().parents[2] / "lab" / "scenarios"


def capture(directory):
    cases = json.loads((directory / "expected.json").read_text())["cases"]
    stages = []
    output = {}
    for stage in ("before", "after"):
        configs = [ParserRegistry.parse(p.read_text(), p.name)[0] for p in sorted((directory / stage).iterdir())]
        stages.append(configs)
        output[stage] = {"configs": configs, "queries": []}
        for case in cases:
            q = dict(case["query"])
            src, dst = q.pop("src"), q.pop("dst")
            path = analyze_reachability(configs, src, dst, **q)
            cells = build_query_matrix(configs, q["protocol"], q["port"], src, dst, ip_version=q.get("ip_version"))
            output[stage]["queries"].append({"path": path, "matrix": cells})
    output["diff"] = compare_snapshots(*stages)
    return jsonable_encoder(output)


@pytest.mark.parametrize("directory", sorted(p for p in LAB.iterdir() if p.is_dir()), ids=lambda p: p.name)
def test_analysis_contract(directory):
    actual = capture(directory)
    cases = json.loads((directory / "expected.json").read_text())["cases"]
    for stage in ("before", "after"):
        key = "expected" if stage == "before" else "after"
        for case, query in zip(cases, actual[stage]["queries"], strict=True):
            assert query["path"]["result"] == case[key]
            assert query["matrix"][0]["result"] == case.get("matrix_" + key, case[key])
    diff = actual["diff"]
    expected_changes = 2 if directory.name in {"fortios", "routeros-ecmp"} else 1
    assert diff["summary"]["changed_rules"] == expected_changes
    assert diff["summary"]["network_changes"] == len(diff["network"]) == 0
    assert all(row["before"] != row["after"] for row in diff["network"] + diff["policies"])
