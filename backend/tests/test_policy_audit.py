"""End-to-end policy regressions from small, synthetic vendor configurations."""
import json
from ipaddress import ip_address, ip_network
from pathlib import Path

import pytest

from app.matrix_query import build_query_matrix
from app.parsers import ParserRegistry
from app.reachability import analyze_reachability
from app.storage import SnapshotStore


def audit_cases():
    for path in sorted(Path(__file__).with_name("fixtures").glob("policy_audit*.json")):
        for code, case in json.loads(path.read_text()).items():
            yield pytest.param(case, id=f"{code}-{case['parser']}")


def segment(config, address):
    return next(s.id for s in config.segments if s.type != "local"
                and any(ip_address(address) in ip_network(n, strict=False) for n in s.networks))


@pytest.mark.parametrize("case", audit_cases())
def test_path_and_matrix(case):
    config, _ = ParserRegistry.parse("\n".join(case["config"]) + "\n", "lab.conf", case["parser"])
    for check in case["checks"]:
        src = segment(config, check["src"])
        dst = segment(config, check["dst"])
        common = {k: check[k] for k in ("protocol", "port", "ip_version")}
        extra = {k: check[k] for k in ("source_port", "source_ip", "destination_ip", "state") if k in check}
        path = analyze_reachability([config], src, dst, source_mode="ingress", **common, **extra)
        assert path["result"] == check["expected"], check
        if "translated_src" in check:
            assert list(path["flow"]["current"]["source_addresses"]) == [check["translated_src"]]
        # Matrix covers the whole segment, without a host or source port filter.
        cell, = build_query_matrix([config], source=src, destination=dst, **common)
        assert cell.result == check.get("matrix", check["expected"]), check


@pytest.mark.parametrize("legacy", [True, False])
@pytest.mark.parametrize("same_site", [True, False])
def test_duplicate_hostname_across_files(tmp_path, legacy, same_site):
    store = SnapshotStore(str(tmp_path / "audit.db"))
    ids = {}
    for order in ("AB", "BA"):
        items = []
        previous = {}
        for site in order:
            raw = f"""hostname lab
interface GigabitEthernet0/0
 ip address 10.0.1.1 255.255.255.0
 ip access-group WEB in
interface GigabitEthernet0/1
 ip address 10.0.2.1 255.255.255.0
ip access-list extended WEB
 10 {'permit' if site == 'A' else 'deny'} tcp any any eq 443
 20 deny ip any any
"""
            filename = f"{site}.conf"
            cfg, _ = ParserRegistry.parse(raw, filename, "cisco_iosxe")
            cfg.device.site = "common" if same_site else site
            previous[filename] = cfg.model_dump_json()
            items.append((filename, raw, cfg))
        sid = store.create("audit", items)
        if legacy:
            with store.connect() as con:
                con.executemany("UPDATE configs SET canonical_json=? WHERE snapshot_id=? AND source_file=?",
                                [(data, sid, name) for name, data in previous.items()])
        configs = store.load(sid)
        assert len({c.device.id for c in configs}) == 2
        assert len({p.id for c in configs for p in c.policies}) == 4
        for cfg in configs:
            filename = cfg.device.source_file
            assert ids.setdefault(filename, cfg.device.id) == cfg.device.id
            assert all(p.device == cfg.device.id for p in cfg.policies)
            assert all(i.segment_id in {s.id for s in cfg.segments} for i in cfg.interfaces)
            src, dst = segment(cfg, "10.0.1.10"), segment(cfg, "10.0.2.10")
            expected = "ALLOW" if filename == "A.conf" else "DENY"
            assert analyze_reachability(configs, src, dst, "tcp", 443)["result"] == expected
            assert build_query_matrix(configs, "tcp", 443, src, dst)[0].result == expected
