"""Evaluate only a Cisco IOS input ACL on the packet arriving at an interface.

This evidence is independent of route discovery, output ACLs and NAT support.
It never promotes an incomplete path into an end-to-end ALLOW.
"""
from .models import CanonicalConfig, Segment
from .ios_forwarding import ios_filter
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
    result = ios_filter(config, ingress, None, packet, ())
    if result is None:
        return unknown("この入口・IP familyに適用された受信ACLを確認できません")
    if result.result == "PARTIAL":
        rule = next((p for p in config.policies if p.id == result.policy), None)
        reasons = rule.unsupported_matches if rule else []
        result.reason += " · " + (" / ".join(reasons) if reasons else "ルール条件または通信範囲に未確定部分があります")
    result.packet_in = packet
    return result
