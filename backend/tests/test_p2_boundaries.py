"""Boundary conditions supplementing the synthetic P2 audit examples."""
import json
from pathlib import Path

import pytest

from app.analyzer import build_matrix
from app.matrix_query import build_query_matrix
from app.parsers import ParserRegistry
from app.reachability import analyze_reachability
from app.routing import active_routes


CASES = json.loads((Path(__file__).parent / "fixtures/policy_audit_p2.json").read_text())


def raw(code):
    return "\n".join(CASES[code]["config"]) + "\n"


def parse(code, text):
    config, _ = ParserRegistry.parse(text, "lab.conf", CASES[code]["parser"])
    return config


def pair(cfg, src=1, dst=2, family=4):
    def lookup(index):
        network = f"10.0.{index}.0/24" if family == 4 else f"2001:db8:{index}::/64"
        return next(s.id for s in cfg.segments if network in s.networks and s.type != "local")
    return lookup(src), lookup(dst)


def trace(cfg, port=443, *, family=4, **kwargs):
    return analyze_reachability([cfg], *pair(cfg, family=family), "tcp", port, ip_version=family, **kwargs)


def summary(cfg, src=1, dst=2):
    source, destination = pair(cfg, src, dst)
    cell, = build_matrix([cfg], [source], [destination])
    return cell


@pytest.mark.parametrize("code", ["S14", "S24", "S34"])
def test_route_distance_controls_best_path(code):
    config = raw(code) + "ip route 10.0.2.0/25 Null0 5\n"
    cfg = parse(code, config)
    assert trace(cfg, destination_ip="10.0.2.10")["result"] == "NO_ROUTE"
    equal = parse(code, config.replace("Null0 5", "Null0 10"))
    assert trace(equal, destination_ip="10.0.2.10")["result"] == "PARTIAL"
    backup = parse(code, config.replace("Null0 5", "Null0 15"))
    assert trace(backup, destination_ip="10.0.2.10")["result"] == "UNKNOWN"


def test_static_route_fields_do_not_confuse_tags_with_distance():
    cfg = parse("R01", raw("R01") + """ip route vrf Lab 192.0.2.0 255.255.255.0 GigabitEthernet0/1 10.0.2.2 15 tag 50
ip route 192.0.2.0/24 10.0.1.123 tag 255
ipv6 route 2001:db8:4::/64 Null0 10
ip route 192.0.2.0 255.255.255.0
""")
    _, via, tagged, v6 = cfg.routes
    assert (via.vrf, via.interface, via.next_hop, via.metric) == ("Lab", "GigabitEthernet0/1", "10.0.2.2", 15)
    assert tagged.metric is None
    assert (v6.destination, v6.route_type, v6.metric) == ("2001:db8:4::/64", "blackhole", 10)


def test_routeros_blackhole_flag_order_comment_and_disabled():
    cfg = parse("M13", raw("M13").split("/ip route")[0] + """/ip route
add dst-address=10.0.3.0/24 gateway=10.0.1.2 comment="to blackhole site"
add dst-address=10.0.4.0/24 blackhole
add blackhole dst-address=10.0.5.0/24 disabled=yes
/ipv6 route
add type=blackhole dst-address=2001:db8::/32
""")
    assert [(r.destination, r.route_type) for r in cfg.routes] == [
        ("10.0.3.0/24", "unicast"), ("10.0.4.0/24", "blackhole"), ("2001:db8::/32", "blackhole")]


def test_pan_same_name_different_family_metric_and_missing_destination():
    cfg = parse("P08", raw("P08") + """set network virtual-router default routing-table ip static-route ONE nexthop discard
set network virtual-router default routing-table ip static-route ONE metric 255
set network virtual-router default routing-table ipv6 static-route ONE destination 2001:db8::/32
set network virtual-router default routing-table ipv6 static-route ONE nexthop ipv6-address 2001:db8:1::2
set network virtual-router default routing-table ip static-route ONE destination 10.0.2.0/25
set network virtual-router default routing-table ip static-route INCOMPLETE nexthop discard
""")
    v4, v6 = active_routes(cfg, "default")
    assert (v4.destination, v4.metric, v4.route_type) == ("10.0.2.0/25", 255, "blackhole")
    assert (v6.destination, v6.next_hop) == ("2001:db8::/32", "2001:db8:1::2")
    assert any("宛先が未指定" in w.reason for w in cfg.unsupported)


@pytest.mark.parametrize("service,app,port,verdict", [
    ("T443", "any", 443, "ALLOW"), ("T443", "ssl", 22, "DENY"),
    ("application-default", "ssl", 443, "PARTIAL"), ("application-default", "ssl", 22, "DENY"),
    ("any", "[ ssl web-browsing ]", 443, "PARTIAL"),
])
def test_pan_app_id_needs_traffic_after_service_match(service, app, port, verdict):
    cfg = parse("P08", raw("P08").replace("WEB service T443", f"WEB service {service}")
                .replace("application ssl", f"application {app}"))
    assert trace(cfg, port)["result"] == verdict
    cell, = build_query_matrix([cfg], "tcp", port, *pair(cfg))
    assert cell.result == verdict
    if verdict == "PARTIAL":
        assert "App-ID" in summary(cfg).reason
        assert "App-ID" in trace(cfg, port)["steps"][0]["reason"]


@pytest.mark.parametrize("code", ["V04", "M08"])
def test_interface_scope_forward_reverse_and_mixed_zone(code):
    cfg = parse(code, raw(code))
    assert summary(cfg).allowed == ["TCP/443"]
    assert not summary(cfg, 2, 1).allowed
    first = next(i for i in cfg.interfaces if i.segment_id == pair(cfg)[0])
    cfg.interfaces.append(first.model_copy(update={"name": "other"}))
    assert "適用インターフェース" in summary(cfg).reason
    assert trace(cfg)["result"] == "PARTIAL"


def test_routeros_negation_empty_and_missing_lists():
    conf = raw("M08")
    negated = parse("M08", conf.replace("in-interface=ether1", "in-interface=!ether1"))
    assert not summary(negated).allowed
    assert summary(negated, 2, 1).allowed == ["TCP/443"]
    ref = conf.replace("in-interface=ether1", "in-interface-list=EDGE")
    empty = parse("M08", ref + "/interface list\nadd name=EDGE\n")
    assert not summary(empty).allowed
    assert trace(empty)["result"] == "DENY"
    unknown = parse("M08", ref)
    assert summary(unknown).result == "PARTIAL"
    assert "適用インターフェース" in summary(unknown).reason
    assert trace(unknown)["result"] == "PARTIAL"


def test_srx_unresolved_scope_warns_and_does_not_translate():
    cfg = parse("D01m", raw("D01m").replace("OUT from zone LAN", "OUT from zone MISSING"))
    assert cfg.nat[0].in_interfaces == ["MISSING"]
    assert any("MISSING" in w.reason for w in cfg.unsupported)
    result = trace(cfg, source_ip="10.0.1.10", destination_ip="10.0.2.10")
    assert result["result"] == "PARTIAL"
    assert list(result["flow"]["current"]["source_addresses"]) == ["10.0.1.10/32"]


def test_srx_from_interface_and_inactive_scope():
    cfg = parse("D01m", raw("D01m").replace("OUT from zone LAN", "OUT from interface ge-0/0/0.0")
                + "set security nat source rule-set OUT from zone MISSING\n"
                + "deactivate security nat source rule-set OUT from zone MISSING\n")
    assert cfg.nat[0].in_interfaces == ["ge-0/0/0.0"]
    assert not cfg.unsupported
    assert list(trace(cfg)["flow"]["current"]["source_addresses"]) == ["10.0.2.1/32"]


def test_voss_egress_is_limited_to_bound_vlan():
    cfg = parse("X13", raw("X13") + "filter acl ace 1 10 enable\nfilter acl ace 1 20 enable\n")
    assert summary(cfg).allowed == ["TCP/443"]
    assert not summary(cfg, 1, 3).allowed
    assert trace(cfg, 22)["result"] == "DENY"
    assert analyze_reachability([cfg], *pair(cfg, 1, 3), "tcp", 22)["result"] == "UNKNOWN"


@pytest.mark.parametrize("state", ["filter acl ace 1 10 disable", "no filter acl ace 1 10 enable",
                                    "default filter acl ace 1 10 enable", "no filter acl ace 1 10",
                                    "no filter acl 1 enable", "filter acl 1 disable"])
def test_disabled_or_removed_ace_does_not_grant_access(state):
    config = raw("X16").split("filter acl ace 1 10 disable")[0]
    inactive = parse("X16", config)
    assert not inactive.policies[0].enabled
    assert any("enable" in w.reason for w in inactive.warnings)
    config += "filter acl ace 1 10 enable\n"
    assert trace(parse("X16", config))["result"] == "ALLOW"
    cfg = parse("X16", config + state + "\n")
    assert not summary(cfg).allowed
    assert trace(cfg)["result"] == "UNKNOWN"


def test_voss_dual_stack_and_ipv6_ace():
    cfg = parse("I09", """snmp-server name lab
vlan create 10 name USERS type port
vlan create 20 name SERVER type port
interface Vlan 10
 ip address 10.0.1.1/24
 ipv6 interface address 2001:db8:1::1/64
interface Vlan 20
 ipv6 interface address 2001:db8:2::1/64
 ip address 10.0.2.1/24
filter acl 1 type inVlan pktType ipv6
filter acl vlan 10 1
filter acl ace 1 10
filter acl ace ipv6 1 10 src-ipv6 eq 2001:db8:1::/64
filter acl ace ipv6 1 10 nxt-hdr eq tcp
filter acl ace protocol 1 10 dst-port eq 443
filter acl ace action 1 10 permit
filter acl ace 1 10 enable
filter acl ace 1 20
filter acl ace action 1 20 drop
filter acl ace 1 20 enable
ipv6 route 2001:db8:3::/64 cost 10 next-hop 2001:db8:2::2 vlan 20 enable
""")
    assert pair(cfg) == pair(cfg, family=6)
    assert trace(cfg, family=6)["result"] == "ALLOW"
    assert trace(cfg, 22, family=6)["result"] == "DENY"
    assert trace(cfg)["result"] == "UNKNOWN"
    assert [(r.destination, r.metric, r.interface) for r in cfg.routes] == [("2001:db8:3::/64", 10, "Vlan20")]


def test_exos_dual_stack_with_ipv6_acl():
    cfg = parse("I08", raw("I08").split("create access-list")[0] + """configure vlan USERS ipaddress 10.0.1.1/24
configure vlan SERVER ipaddress 10.0.2.1/24
configure vlan SERVER ipaddress 2001:db8:2::1/64
create access-list STOP "protocol tcp;source-address 2001:db8:1::/64;destination-port 22;" "deny;"
configure access-list STOP vlan USERS ingress
""")
    assert pair(cfg) == pair(cfg, family=6)
    assert all(len(i.addresses) == 2 for i in cfg.interfaces)
    assert trace(cfg, family=6)["result"] == "ALLOW"
    assert trace(cfg, 22, family=6)["result"] == "DENY"
    assert trace(cfg, 22)["result"] == "UNKNOWN"
