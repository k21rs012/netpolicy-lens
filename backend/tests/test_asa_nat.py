"""ASA and FTD CLI use real addresses and real ports for access control."""
import pytest

from app.parsers import ParserRegistry
from app.reachability import analyze_reachability

BASE = """ASA Version 9.18(3)
hostname fw
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.1 255.255.255.0
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.0.0.1 255.255.255.0
object network USERS
 subnet 10.0.0.0 255.255.255.0
 nat (inside,outside) dynamic interface
object network SERVER
 host 10.0.0.10
 nat (inside,outside) static 203.0.113.10 service tcp https 8443
access-list INBOUND extended permit tcp any object SERVER eq https
access-group INBOUND in interface outside
access-list OUTBOUND extended permit ip 10.0.0.0 255.255.255.0 any
access-group OUTBOUND in interface inside
"""
INSIDE = "fw-zone-inside"
OUTSIDE = "fw-zone-outside"


def parse(raw=BASE):
    return ParserRegistry.parse(raw, "fw.conf")[0]


def incoming(cfg, port=8443, address="203.0.113.10", destination=OUTSIDE):
    return analyze_reachability([cfg], OUTSIDE, destination, "tcp", port, source_port=30001,
                                source_ip="203.0.113.20", destination_ip=address)


def outgoing(cfg, src="10.0.0.10", sport=443):
    return analyze_reachability([cfg], INSIDE, OUTSIDE, "tcp", 80, source_port=sport,
                                source_ip=src, destination_ip="203.0.113.20")


@pytest.mark.parametrize("header,os", [("ASA Version 9.18(3)", "asa"), ("FTD Version 7.4.1", "ftd")])
def test_auto_nat_real_ip_and_port_and_static_before_dynamic(header, os):
    config = parse(BASE.replace("ASA Version 9.18(3)", header))
    assert config.device.network_os == os
    assert [r.name for r in config.nat] == ["SERVER", "USERS"]
    assert not config.unsupported
    inbound = incoming(config)
    assert inbound["result"] == "ALLOW"
    step, = inbound["steps"]
    assert step["egress"] == INSIDE
    assert step["packet_out"]["destination_addresses"] == ["10.0.0.10/32"]
    assert step["packet_out"]["destination_port"] == 443
    assert step["nat"][0]["applied"] and "実アドレス" in step["nat"][0]["evaluation_order"]
    assert step["trace"]["raw_config"].endswith("object SERVER eq https")
    outbound = outgoing(config)
    assert outbound["result"] == "ALLOW"
    assert outbound["flow"]["current"]["source_port"] == 8443
    assert outbound["flow"]["current"]["source_addresses"] == ["203.0.113.10/32"]
    for src, port in (("10.0.0.11", 443), ("10.0.0.10", 5000)):
        dynamic = outgoing(config, src, port)
        assert dynamic["result"] == "PARTIAL"
        assert dynamic["flow"]["current"]["source_addresses"] == ["203.0.113.1/32"]
        assert dynamic["flow"]["current"]["source_port"] is None


def test_asa_deny_and_inactive_acl_cannot_be_mistaken_for_permission():
    raw = BASE.replace("object SERVER eq https", "host 203.0.113.10 eq 8443")
    denied = incoming(parse(raw))
    assert denied["result"] == "DENY" and denied["steps"][0]["nat"][0]["applied"]
    config = parse(BASE.replace("OUTBOUND extended permit", "OUTBOUND extended deny"))
    result = outgoing(config)
    assert result["result"] == "DENY" and not result["steps"][0]["nat"]
    assert result["flow"]["current"] == result["flow"]["original"]
    assert incoming(parse(BASE.replace("SERVER eq https", "SERVER eq https inactive")))["result"] != "ALLOW"


def test_interface_pat_missing_session_and_dhcp():
    config = parse(BASE.replace("static 203.0.113.10", "static interface"))
    assert incoming(config, address="203.0.113.1")["result"] == "ALLOW"
    unknown = incoming(config, 444, "203.0.113.1")
    assert unknown["result"] == "PARTIAL" and not unknown["steps"][0]["nat"][0]["applied"]
    config = parse(BASE.replace("203.0.113.1 255.255.255.0", "dhcp setroute"))
    assert config.interfaces[0].addresses == []


def test_manual_static_source_resolves_objects_and_honors_sections():
    raw = BASE.replace(" nat (inside,outside) static 203.0.113.10 service tcp https 8443\n", "")
    raw += """nat (inside,outside) source static SERVER PUBLIC no-proxy-arp
object network PUBLIC
 host 192.0.2.50
"""
    config = parse(raw)
    public = next(s.id for s in config.segments if s.type == "logical")
    assert incoming(config, 443, "192.0.2.50", public)["result"] == "ALLOW"
    assert outgoing(config)["flow"]["current"]["source_addresses"] == ["192.0.2.50/32"]
    after = parse(raw.replace("source static", "after-auto source static"))
    assert outgoing(after)["flow"]["current"]["source_addresses"] == ["203.0.113.1/32"]
    disabled = parse(raw.replace("no-proxy-arp", "inactive"))
    assert outgoing(disabled)["result"] == "PARTIAL"
    assert not any(s.type == "logical" for s in disabled.segments)


@pytest.mark.parametrize("rule", [
    "nat (inside,outside) source static SERVER SERVER destination static PUBLIC PUBLIC",
    "nat (inside,outside) source dynamic USERS UNKNOWN",
    "nat (unknown,outside) source static SERVER interface",
    "nat (inside,outside) source static USERS interface",
    "nat (inside,outside) source dynamic USERS interface service SERVICE SERVICE",
])
def test_unsupported_translations_block_an_optimistic_permit(rule):
    config = parse(BASE + rule + "\n")
    assert config.unsupported
    result = outgoing(config)
    assert result["result"] == "PARTIAL"
    assert result["flow"]["current"] == result["flow"]["original"]
    assert not result["steps"][0]["nat"][0]["applied"]


def test_legacy_asa_snapshot_is_not_reinterpreted():
    config = parse()
    config.nat[0].semantics_version = 0
    result = outgoing(config)
    assert result["result"] == "PARTIAL" and "再取り込み" in result["route_reason"]


def test_reopened_object_and_versionless_asa_config_preserve_real_ip_for_acl():
    raw = BASE.replace("ASA Version 9.18(3)\n", "").replace(
        " nat (inside,outside) static", "object network SERVER\n nat (inside,outside) static")
    cfg = parse(raw)
    assert cfg.device.network_os == "asa"
    assert incoming(cfg)["result"] == "ALLOW"
    assert cfg.policies[0].dst == ["10.0.0.10/32"]
    assert cfg.policies[0].trace.raw_config.startswith("access-list INBOUND")
    ftd = parse("FTD Version 7.4.1\n" + raw + "Cryptochecksum: example\n")
    assert ftd.device.network_os == "ftd"
    assert incoming(ftd)["result"] == "ALLOW"
