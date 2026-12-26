"""Cisco classic NAT from running-config through the public path and matrix APIs."""
import pytest

from app.analyzer import build_matrix
from app.diff import compare_snapshots
from app.snapshot_backup import decode_backup, encode_backup
from app.matrix_query import build_query_matrix
from app.parsers import ParserRegistry
from app.reachability import analyze_reachability

LAN = "edge-gigabitethernet0-0"
WAN = "edge-gigabitethernet0-1"
BASE = """version 17.15
hostname edge
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 ip nat inside
 ip access-group LAN in
interface GigabitEthernet0/1
 ip address 203.0.113.1 255.255.255.0
 ip nat outside
 ip access-group WAN in
ip access-list extended LAN
 10 permit ip any any
ip access-list extended WAN
 10 permit ip any any
ip access-list standard TRANSLATE
 10 deny host 10.0.0.9
 20 permit 10.0.0.0 0.0.0.255
"""
PAT = "ip nat inside source list TRANSLATE interface GigabitEthernet0/1 overload\n"
STATIC = "ip nat inside source static tcp 10.0.0.10 443 203.0.113.10 8443 extendable\n"
ONE = "ip nat inside source static 10.0.0.10 203.0.113.10\n"


def parse(raw=BASE + PAT + STATIC):
    return ParserRegistry.parse(raw, "ios.conf")[0]


def outbound(config, src="10.0.0.10", sport=443, port=80, **kwargs):
    return analyze_reachability([config], LAN, WAN, "tcp", port, source_port=sport,
                                source_ip=src, destination_ip="203.0.113.20", **kwargs)


def inbound(config, ip="203.0.113.10", port=8443, target=WAN, proto="tcp"):
    return analyze_reachability([config], WAN, target, proto, port, source_port=12345,
                                source_ip="198.51.100.5", source_mode="ingress", destination_ip=ip)


def effect(result):
    return result["steps"][0]["nat"][0]


def test_port_forward_uses_public_input_then_private_route_and_output():
    raw = BASE.replace(" ip nat inside", " ip nat inside\n ip access-group TO_LAN out")
    raw = raw.replace("WAN\n 10 permit ip any any", "WAN\n 10 permit tcp any host 203.0.113.10 eq 8443")
    config = parse(raw + "ip access-list extended TO_LAN\n 10 permit tcp any host 10.0.0.10 eq 443\n" + STATIC)
    assert config.device.network_os == "ios-xe"
    assert config.nat[0].in_interfaces == ["GigabitEthernet0/0"]
    assert config.nat[0].out_interfaces == ["GigabitEthernet0/1"]
    result = inbound(config)
    assert result["result"] == "ALLOW"
    step = result["steps"][0]
    assert step["egress"] == LAN
    assert [c["result"] for c in step["chains"]] == ["ALLOW", "ALLOW"]
    assert step["packet_in"]["destination_port"] == 8443
    assert step["packet_out"]["destination_port"] == 443
    assert step["packet_out"]["destination_addresses"] == ["10.0.0.10/32"]
    assert effect(result)["trace"]["raw_config"] == STATIC.strip()
    assert effect(result)["stage"] == "destination" and effect(result)["applied"]
    denied = inbound(config, port=8444)
    assert denied["result"] == "DENY" and not denied["steps"][0]["nat"]
    assert denied["flow"]["current"] == denied["flow"]["original"]
    config.policies[-1].action = "deny"
    denied = inbound(config)
    assert denied["result"] == "DENY" and effect(denied)["applied"]


def test_static_precedes_overload_uses_source_port_before_egress_filter():
    raw = BASE.replace(" ip nat outside", " ip nat outside\n ip access-group TO_WAN out")
    raw += "ip access-list extended TO_WAN\n 10 permit tcp host 203.0.113.10 eq 8443 any eq 80\n"
    config = parse(raw + PAT + STATIC)
    result = outbound(config)
    assert result["result"] == "ALLOW"
    assert effect(result)["type"] == "static"
    assert effect(result)["stage"] == "source"
    packet = result["flow"]["current"]
    assert packet["source_addresses"] == ["203.0.113.10/32"]
    assert packet["source_port"] == 8443 and packet["destination_port"] == 80
    assert outbound(config, sport=12345)["result"] == "DENY"
    unknown = outbound(config, sport=None)
    assert unknown["result"] == "PARTIAL" and not effect(unknown)["applied"]


@pytest.mark.parametrize("version", ["15.2", "17.15"])
def test_one_to_one_reversible_static_and_no_translation_within_inside(version):
    config = parse(BASE.replace("17.15", version) + ONE)
    assert config.device.network_os == ("ios" if version == "15.2" else "ios-xe")
    assert effect(outbound(config))["translated_src"] == "203.0.113.10"
    result = inbound(config, proto="udp", port=53)
    assert effect(result)["translated_dst"] == "10.0.0.10"
    assert result["flow"]["current"]["destination_port"] == 53
    assert not outbound(config, src="10.0.0.11")["steps"][0]["nat"]
    internal = parse(BASE + ONE + "interface Vlan30\n ip address 10.1.0.1 255.255.255.0\n ip nat inside\n")
    result = analyze_reachability([internal], LAN, "edge-vlan30", "tcp", 443, source_ip="10.0.0.10")
    assert result["result"] == "ALLOW" and not result["steps"][0]["nat"]


def test_acl_selects_overload_but_never_creates_a_forwarding_permission():
    config = parse(BASE + PAT)
    result = outbound(config)
    assert result["result"] == "PARTIAL"
    nat = effect(result)
    assert nat["applied"] and nat["confidence"] == "PARTIAL"
    assert nat["acl"]["result"] == "MATCH" and "20 permit" in nat["acl"]["trace"]["raw_config"]
    assert nat["after"]["source_addresses"] == ["203.0.113.1/32"]
    assert nat["after"]["source_port"] is None
    assert nat["after"]["destination_port"] == 80
    assert inbound(config, ip="203.0.113.1")["result"] == "PARTIAL"
    unbound = parse(BASE.replace(" ip access-group LAN in\n", "") + PAT)
    assert outbound(unbound)["result"] == "UNKNOWN"
    excluded = outbound(config, src="10.0.0.9")
    assert excluded["result"] == "ALLOW"
    assert effect(excluded)["acl"]["result"] == "EXCLUDED"
    assert not effect(excluded)["applied"]
    assert excluded["flow"]["current"] == excluded["flow"]["original"]
    implicit = outbound(config, src="192.0.2.2", source_mode="ingress")
    assert implicit["result"] == "ALLOW"
    assert "暗黙deny" in effect(implicit)["acl"]["reason"]


def test_numbered_extended_acl_and_late_pool_definition():
    raw = BASE + "access-list 101 permit tcp 10.0.0.0 0.0.0.255 any eq 443\n"
    raw += "ip nat inside source list 101 pool INTERNET\n"
    raw += "ip nat pool INTERNET 192.0.2.10 192.0.2.10 prefix-length 24\n"
    config = parse(raw)
    assert effect(outbound(config))["acl"]["result"] == "EXCLUDED"
    allowed = outbound(config, port=443)
    assert allowed["result"] == "ALLOW"
    assert effect(allowed)["translated_src"] == "192.0.2.10"
    assert allowed["flow"]["current"]["source_port"] == 443
    pool = parse(raw.replace("192.0.2.10 prefix-length", "192.0.2.15 prefix-length"))
    partial = outbound(pool, port=443)
    assert partial["result"] == "PARTIAL" and not effect(partial)["applied"]


@pytest.mark.parametrize("raw,reason", [
    (BASE + PAT.replace("TRANSLATE", "ABSENT"), "未定義"),
    (BASE + PAT.replace("list", "route-map"), "route-map"),
    (BASE + ONE + ONE.replace("113.10", "113.11"), "複数"),
    (BASE + STATIC.replace("8443", "99999"), "ポート"),
    (BASE.replace(" ip nat outside\n", "") + PAT, "適用先"),
    (BASE + ONE + "ip nat outside source static 192.0.2.2 203.0.113.8\n", "未対応"),
    (BASE + PAT.replace("GigabitEthernet0/1", "Vlan20"), "見つかりません"),
])
def test_unresolved_rules_do_not_guess_translations(raw, reason):
    result = outbound(parse(raw))
    assert result["result"] == "PARTIAL" and reason in effect(result)["note"]
    assert not effect(result)["applied"] and result["flow"]["current"] == result["flow"]["original"]


def test_legacy_snapshot_requests_reimport_and_preserves_evidence():
    config = parse(BASE + ONE)
    config.nat[0].semantics_version = 0
    result = outbound(config)
    assert "再取り込み" in result["route_reason"] and not effect(result)["applied"]
    assert effect(result)["translated_src"] == "203.0.113.10"


def test_dhcp_preview_preserves_hit_and_separates_ingress_from_nat():
    config = parse(BASE.replace("203.0.113.1 255.255.255.0", "dhcp") + PAT)
    result = analyze_reachability([config], LAN, WAN, "tcp", 443, source_ip="10.0.0.12", source_mode="ingress")
    assert result["result"] == "UNKNOWN" and not result["steps"]
    assert result["ingress_acl"]["result"] == "ALLOW"
    preview, = result["nat_preview"]
    assert preview["acl"]["result"] == "MATCH" and "DHCP" in preview["note"]
    assert not preview["applied"] and preview["after"] is None
    assert result["flow"]["current"] == result["flow"]["original"]


def test_interface_static_pat_and_wrong_port_never_assumes_session():
    config = parse(BASE + STATIC.replace("203.0.113.10", "interface GigabitEthernet0/1"))
    assert effect(inbound(config, "203.0.113.1"))["translated_port"] == 443
    assert effect(outbound(config))["translated_src"] == "203.0.113.1"
    wrong = inbound(config, "203.0.113.1", 443)
    assert wrong["result"] == "PARTIAL" and not effect(wrong)["applied"]
    existing = outbound(config, state="established")
    assert existing["result"] == "PARTIAL" and not effect(existing)["applied"]


def test_static_global_query_endpoint_and_matrix_show_nat_and_no_fake_route():
    config = parse(BASE + STATIC.replace("203.0.113.10", "192.0.2.10"))
    target = next(s.id for s in config.segments if s.type == "logical")
    result = inbound(config, "192.0.2.10", target=target)
    assert result["result"] == "ALLOW" and result["steps"][0]["egress"] == LAN
    cell, = build_query_matrix([config], "tcp", 8443, WAN, target)
    assert cell.result == "ALLOW"
    assert cell.traces[0]["nat"][0]["translated_dst"] == "10.0.0.10"
    assert build_matrix([config], [target], [LAN])[0].result == "UNKNOWN"
    assert analyze_reachability([config], target, LAN, "tcp", 443)["result"] == "UNKNOWN"
    assert outbound(config)["result"] == "ALLOW"


def test_dnat_route_must_exit_inside():
    config = parse(BASE + ONE.replace("10.0.0.10", "203.0.113.11"))
    result = inbound(config)
    assert result["result"] == "PARTIAL" and not effect(result)["applied"]
    assert result["flow"]["current"] == result["flow"]["original"]


def test_ecmp_preserves_translation_for_each_downstream_filter():
    from test_ecmp import diamond

    configs = diamond()
    raw = BASE.replace("203.0.113.1", "192.0.2.1") + ONE.replace("203.0.113.10", "192.0.2.10")
    raw += "ip route 10.0.9.0 255.255.255.0 192.0.2.2\nip route 10.0.9.0 255.255.255.0 192.0.2.3\n"
    configs[0] = parse(raw)
    configs[1].policies[0].src = ["192.0.2.10/32"]
    configs[2].policies[0].src = ["10.0.0.10/32"]
    result = analyze_reachability(configs, LAN, "r3-out", "tcp", 443,
                                  source_ip="10.0.0.10", destination_ip="10.0.9.20")
    assert result["result"] == "PARTIAL" and result["paths_complete"]
    assert {p["steps"][1]["device"]: p["result"] for p in result["paths"]} == {"r1": "ALLOW", "r2": "DENY"}
    for path in result["paths"]:
        assert path["steps"][1]["packet_in"]["source_addresses"] == ["192.0.2.10/32"]
        assert path["flow"]["original"]["source_addresses"] == ["10.0.0.10/32"]


def test_snapshot_backup_and_conditioned_diff_keep_port_translation():
    raw = BASE + STATIC.replace("203.0.113.10", "192.0.2.10")
    metadata = dict(id="snapshot", name="NAT", created_at="2026-09-10T00:00:00+00:00",
                    device_count=1, parser_version="0.1.0", restored_from=None)
    restored = decode_backup(encode_backup(metadata, [("ios.conf", raw, parse(raw))])).configs[0].canonical
    public = next(s.id for s in restored.segments if s.type == "logical")
    assert effect(inbound(restored, "192.0.2.10", target=public))["translated_port"] == 443
    after = parse(raw.replace("8443", "9443"))
    delta = compare_snapshots([restored], [after], "tcp", 8443, ip_version=4)
    assert delta["summary"]["network_changes"] == 1
    change = next(c for c in delta["communications"] if c["source"] == WAN and c["destination"] == public)
    assert change["before_result"] == "ALLOW" and change["after_result"] == "PARTIAL"
    assert change["removed_allow"] == ["TCP/8443"]


def test_missing_or_ambiguous_acl_cannot_implicitly_select_overload():
    raw = BASE.replace("20 permit", "10 permit")
    result = outbound(parse(raw + PAT))
    assert result["result"] == "PARTIAL" and effect(result)["acl"]["result"] == "PARTIAL"
    assert not effect(result)["applied"]
    raw = BASE.replace("standard TRANSLATE", "extended TRANSLATE").replace(
        "10 deny host 10.0.0.9", "10 deny object-group APP any any").replace(
        "20 permit 10.0.0.0 0.0.0.255", "20 permit ip any any")
    assert effect(outbound(parse(raw + PAT)))["acl"]["result"] == "PARTIAL"
    missing = outbound(parse(BASE.replace("LAN in", "MISSING in") + ONE))
    assert missing["result"] == "UNKNOWN"


def test_overload_unknown_source_port_does_not_permit_egress_acl():
    raw = BASE.replace(" ip nat outside", " ip nat outside\n ip access-group CHECK out")
    raw += "ip access-list extended CHECK\n 10 permit tcp host 203.0.113.1 eq 443 any\n" + PAT
    result = outbound(parse(raw))
    assert result["result"] == "PARTIAL"
    assert result["steps"][0]["chains"][-1]["result"] == "PARTIAL"


def test_ipv4_nat_does_not_affect_ipv6_and_nat_selectors_do_not_bind_as_filters():
    raw = BASE.replace(" ip nat inside", " ipv6 address 2001:db8:1::1/64\n ipv6 traffic-filter SIX in\n ip nat inside")
    raw = raw.replace(" ip nat outside", " ipv6 address 2001:db8:2::1/64\n ip nat outside")
    config = parse(raw + PAT + "ipv6 access-list SIX\n 10 permit ipv6 any any\n")
    result = analyze_reachability([config], LAN, WAN, "tcp", 443, ip_version=6)
    assert result["result"] == "ALLOW" and not result["steps"][0]["nat"]
    assert all(p.direction == "unknown" for p in config.policies if p.name == "TRANSLATE")


def test_conditioned_matrix_shows_unconfirmed_dhcp_selector_with_no_permissions():
    config = parse(BASE.replace("203.0.113.1 255.255.255.0", "dhcp").replace(
        " 10 deny host 10.0.0.9\n", "") + PAT)
    cell, = build_query_matrix([config], "tcp", 443, LAN, WAN)
    assert cell.result == "UNKNOWN" and not cell.allowed
    assert cell.traces[0]["preview"] and cell.traces[0]["nat"][0]["acl"]["result"] == "MATCH"


def test_non_applicable_selector_falls_through_and_duplicate_hits_remain_ambiguous():
    raw = BASE + PAT + "access-list 1 permit 10.0.0.0 0.0.0.255\n" + PAT.replace("TRANSLATE", "1")
    config = parse(raw)
    excluded, applied = outbound(config, src="10.0.0.9")["steps"][0]["nat"]
    assert excluded["acl"]["result"] == "EXCLUDED" and applied["applied"]
    assert applied["acl"]["trace"]["raw_config"].startswith("access-list 1 permit")
    ambiguous = outbound(config)
    assert ambiguous["result"] == "PARTIAL"
    assert all(not e["applied"] for e in ambiguous["steps"][0]["nat"])
