"""Evaluate only a Cisco IOS input ACL on the packet arriving at an interface.

This evidence is independent of route discovery, output ACLs and NAT support.
It never promotes an incomplete path into an end-to-end ALLOW.
"""
from .models import CanonicalConfig, Segment
from .policy_engine import evaluate_device
from .reachability_models import HopResult, Packet


def evaluate_ingress_acl(config: CanonicalConfig, ingress: Segment, packet: Packet) -> HopResult:
    def unknown(reason):
        return HopResult(device=config.device.id, ingress=ingress.id, egress=ingress.id,
                         result="UNKNOWN", reason=reason, packet_in=packet)

    if config.device.network_os not in {"ios", "ios-xe"}:
        return unknown("入口ACLの個別判定は現在Cisco IOS / IOS-XEに対応しています")
    if not packet.source_addresses or packet.ip_version is None:
        return unknown("入口ACLの判定には送信元IPまたはIP familyを確定できる範囲が必要です")
    interfaces = [i for i in config.interfaces if i.segment_id == ingress.id]
    if len(interfaces) != 1:
        return unknown("入口Interfaceを一意に特定できません")
    interface = interfaces[0]
    bound = (interface.acl_by_family.get(packet.ip_version, {}).get("in", [])
             if interface.acl_by_family else interface.acl_in)
    names = {p.name for p in config.policies if p.ip_version in {None, packet.ip_version}}
    if any(name not in names for name in bound):
        return unknown("入口に参照されているACLの定義が不足しています")
    # Unbound NAT/VTY/SNMP definitions and outbound ACLs must not participate.
    policies = [p for p in config.policies if p.enabled and p.direction == "in"
                and p.interface == interface.name and p.ip_version in {None, packet.ip_version}]
    if not policies:
        return unknown("この入口・IP familyに適用された受信ACLを確認できません")
    target = Segment(id="ingress-acl-target", name="NAT前の宛先", type="interface",
                     device=config.device.id, networks=list(packet.destination_addresses))
    view = config.model_copy(update={"policies": policies})
    result = evaluate_device(view, ingress, target, packet.protocol, packet.destination_port, packet=packet)
    if result.result == "PARTIAL":
        rule = next((p for p in policies if p.id == result.policy), None)
        reasons = rule.unsupported_matches if rule else []
        result.reason += " · " + (" / ".join(reasons) if reasons else "ルール条件または通信範囲に未確定部分があります")
    result.packet_in = packet
    return result
