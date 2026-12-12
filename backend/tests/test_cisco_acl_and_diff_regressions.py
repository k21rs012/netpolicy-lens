import pytest

from app.diff import compare_snapshots
from app.matrix_query import build_query_matrix
from app.parsers import ParserRegistry
from app.reachability import analyze_reachability


BASE = """version 17.15
hostname edge
interface GigabitEthernet1
 ip address 192.0.2.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
 ip access-group LAN in
interface GigabitEthernet2
 ip address 198.51.100.1 255.255.255.0
 ipv6 address 2001:db8:2::1/64
ip access-list extended LAN
 """


def parse(rules, base=BASE):
    return ParserRegistry.parse(base + rules, "edge.conf")[0]


def check(config, expected, protocol="tcp", port=80, family=4, source_port=None):
    src, dst = (s.id for s in config.segments)
    result = analyze_reachability([config], src, dst, protocol, port, ip_version=family,
                                  source_mode="ingress", source_port=source_port)
    assert result["ingress_acl"]["result"] == expected
    assert result["result"] == expected
    if source_port is None:
        cells = build_query_matrix([config], protocol, port, ip_version=family)
        assert next(c.result for c in cells if (c.source, c.destination) == (src, dst)) == expected


@pytest.mark.parametrize("protocol,name,port", [
    ("tcp", "www", 80), ("tcp", "telnet", 23), ("udp", "snmp", 161), ("udp", "ntp", 123),
    ("tcp", "80 443", 443), ("tcp", "range www https", 110),
])
def test_deny_before_permit(protocol, name, port):
    config = parse(f"10 deny {protocol} any any {'' if name.startswith('range') else 'eq '}{name} log\n 20 permit ip any any")
    check(config, "DENY", protocol, port)
    check(config, "ALLOW", protocol, 9000)


def test_source_and_destination_port_lists():
    config = parse("deny tcp any eq 22 www any eq 80 https\n permit ip any any")
    check(config, "DENY", port=443, source_port=80)
    check(config, "ALLOW", port=443, source_port=81)


@pytest.mark.parametrize("condition", ["any any eq", "any any range 10", "any eq", "any any eq unknown-service", "any any eq 443 unknown-service", "any"])
def test_incomplete_acl_preserves_following_rules(condition):
    config = parse(f"10 deny tcp {condition}\n 20 permit ip any any")
    assert config.warnings and len(config.policies) == 2
    check(config, "PARTIAL")
    check(config, "ALLOW", "udp")


def test_same_name_acls_are_bound_by_family():
    rules = "10 deny ip any any\nipv6 access-list LAN\n 10 permit icmp any any\n 20 deny ipv6 any any"
    config = parse(rules)
    check(config, "UNKNOWN", "icmpv6", None, 6)
    both = parse(rules, BASE.replace("LAN in", "LAN in\n ipv6 traffic-filter LAN in"))
    assert len(both.policies) == 3
    check(both, "DENY")
    check(both, "ALLOW", "icmpv6", None, 6)
    check(both, "DENY", family=6)


def test_missing_ipv6_acl_does_not_hide_ipv4_verdict():
    config = parse("permit ip any any", BASE.replace("LAN in", "LAN in\n ipv6 traffic-filter MISSING in"))
    check(config, "ALLOW")
    check(config, "UNKNOWN", family=6)


def test_duplicate_sequence_diff():
    rules = "10 permit tcp any any eq 80\n 10 deny ip any any"
    before = parse(rules)
    diff = compare_snapshots([before], [parse(rules.replace("80", "443"))])
    assert diff["summary"]["changed_rules"] == 1
    assert diff["policies"][0]["fields"] == [{"field": "dst_ports", "before": ["80"], "after": ["443"]}]
    removed = compare_snapshots([before], [parse("10 permit ip any any")])
    assert removed["summary"]["removed_rules"] == 1


def test_route_and_nat_diff():
    a = "ip route 0.0.0.0 0.0.0.0 198.51.100.2"
    b = "ip route 0.0.0.0 0.0.0.0 198.51.100.3"
    nat = "ip nat inside source static 192.0.2.2 198.51.100.12"
    before = parse(f"permit ip any any\n{a}\n{b}\n{nat}")
    reordered = parse(f"permit ip any any\n{b}\n{a}\n!\n{nat}")
    assert not compare_snapshots([before], [reordered])["network"]
    after = parse(f"permit ip any any\n{b}\n{a[:-1]}4\n{nat[:-1]}3")
    diff = compare_snapshots([before], [after])
    assert diff["summary"]["network_changes"] == 2
    assert [(item["kind"], item["fields"][0]["field"]) for item in diff["network"]] == [
        ("route", "next_hop"), ("nat", "translated_src")]
