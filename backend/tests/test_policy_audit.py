"""End-to-end policy regressions from small, synthetic vendor configurations."""
import json
from ipaddress import ip_address, ip_network
from pathlib import Path

import pytest

from app.analyzer import build_matrix
from app.matrix_query import build_query_matrix
from app.parsers import ParserRegistry
from app.reachability import analyze_reachability
from app.storage import SnapshotStore


def audit_cases():
    for path in sorted(Path(__file__).with_name("fixtures").glob("policy_audit*.json")):
        for code, case in json.loads(path.read_text()).items():
            yield pytest.param(code, case, id=f"{code}-{case['parser']}")


def segment(config, address):
    return next(s.id for s in config.segments if s.type != "local"
                and any(ip_address(address) in ip_network(n, strict=False) for n in s.networks))


ROUTES = {
    "X01": ("0.0.0.0/0", "10.0.2.254", None),
    "X11": ("0.0.0.0/0", "10.0.2.254", None),
    "X14": ("10.0.2.0/25", "10.0.1.99", None),
    "R08": ("::/0", "2001:db8:1::fe", None),
    "C39": ("10.0.2.0/25", "10.0.1.99", 10),
    **{code: ("10.0.2.0/25", "10.0.1.99", 10) for code in ("S14", "S24", "S34")},
    "R07": ("10.0.2.0/25", "10.0.1.99", 255),
    **{code: ("2001:db8:2::/65", "2001:db8:1::fe", None) for code in ("C16", "C26", "C36")},
}


@pytest.mark.parametrize("code,case", audit_cases())
def test_path_and_matrix(code, case):
    raw = "\n".join(case["config"]) + "\n"
    if "reject" in case:
        with pytest.raises(ValueError, match=case["reject"]):
            ParserRegistry.parse(raw, "lab.conf", case["parser"])
        return
    config, ranked = ParserRegistry.parse(raw, "lab.conf", case["parser"])
    if code.startswith("D") or code == "J00":
        assert ranked[0].parser_id == case["parser"]
    if code in ROUTES:
        assert [(r.destination, r.next_hop, r.metric) for r in config.routes] == [ROUTES[code]]
    if code in {"D03a", "D04a"}:
        auto, _ = ParserRegistry.parse(raw, "lab.conf")
        assert auto == config
    if code in {"D01m", "J10"}:
        assert not config.unsupported
        assert config.nat[0].in_interfaces == (["LAN"] if code == "D01m" else ["WAN"])
    if code in {"N27", "N34"}:
        assert config.nat[0].out_interfaces == ["ether2"]
    if code == "F07":
        assert not config.routes
    if code == "M07":
        assert config.unsupported
    if code.startswith("H-"):
        assert any(i.disabled for i in config.interfaces)
        assert config.warnings
    for check in case["checks"]:
        src = segment(config, check["src"])
        dst = segment(config, check["dst"])
        common = {k: check[k] for k in ("protocol", "port", "ip_version")}
        extra = {k: check[k] for k in ("source_port", "source_ip", "destination_ip", "state") if k in check}
        path = analyze_reachability([config], src, dst, source_mode="ingress", **common, **extra)
        assert path["result"] == check["expected"], check
        if "reason" in check:
            assert check["reason"] in path["steps"][0]["reason"]
        if check["expected"] == "NO_ROUTE" and check.get("reason") == "破棄経路":
            assert path["steps"][0]["result"] == "NO_ROUTE"
            assert [(r.destination, r.route_type, r.next_hop) for r in config.routes] == [
                ("10.0.2.0/25", "blackhole", None)]
        if "summary_allowed" in check:
            summary, = build_matrix([config], [src], [dst])
            assert summary.allowed == check["summary_allowed"]
        if code == "D01a" and check["expected"] == "PARTIAL":
            assert list(path["flow"]["current"]["source_addresses"]) == ["10.0.2.1/32"]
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


def test_asa_global_rule_cannot_override_explicit_input_deny():
    raw = """ASA Version 9.18(3)
hostname lab
interface GigabitEthernet0/0
 nameif inside
 ip address 10.0.1.1 255.255.255.0
interface GigabitEthernet0/1
 nameif outside
 ip address 10.0.2.1 255.255.255.0
access-list ALL extended permit ip any any
access-group ALL global
access-list BLOCK extended deny tcp any any eq 22
access-group BLOCK in interface inside
"""
    cfg, _ = ParserRegistry.parse(raw, "asa.conf")
    src, dst = segment(cfg, "10.0.1.10"), segment(cfg, "10.0.2.10")
    assert analyze_reachability([cfg], src, dst, "tcp", 22)["result"] == "DENY"
    assert analyze_reachability([cfg], src, dst, "tcp", 443)["result"] == "ALLOW"


def test_disabled_svi_with_active_access_port():
    raw = """version 12.4
hostname lab
vlan 20
interface GigabitEthernet0/0
 ip address 10.0.1.1 255.255.255.0
 ip access-group WEB in
interface GigabitEthernet0/1
 switchport access vlan 20
 no shutdown
interface Vlan20
 ip address 10.0.2.1 255.255.255.0
 shutdown
ip access-list extended WEB
 10 permit ip any any
"""
    cfg, _ = ParserRegistry.parse(raw, "svi.conf", "cisco_ios")
    src, dst = segment(cfg, "10.0.1.10"), segment(cfg, "10.0.2.10")
    assert analyze_reachability([cfg], src, dst, "tcp", 443)["result"] == "NO_ROUTE"
    assert analyze_reachability([cfg], dst, src, "tcp", 443)["result"] == "NO_ROUTE"
