"""Split IOS filters around routing and NAT without treating a NAT ACL as a filter."""
from __future__ import annotations

from .models import CanonicalConfig, Segment
from .nat_pipeline import apply_nat_stage
from .policy_engine import evaluate_device
from .reachability_models import HopResult, NatStage, Packet


def ios_filter(config: CanonicalConfig, ingress: Segment, egress: Segment | None,
               packet: Packet, original_destination: tuple[str, ...]) -> HopResult | None:
    direction = "out" if egress else "in"
    segment = egress or ingress
    interfaces = [i for i in config.interfaces if i.segment_id == segment.id]
    names = {i.name for i in interfaces}
    policies = [p for p in config.policies if p.enabled and p.direction == direction
                and p.ip_version in {None, packet.ip_version}
                and (p.interface in names or segment.id in (p.src_segments if not egress else p.dst_segments))]
    bound = {name for i in interfaces for name in (
        i.acl_by_family.get(packet.ip_version, {}).get(direction, []) if i.acl_by_family
        else i.acl_out if egress else i.acl_in
    )}
    if bound - {p.name for p in policies}:
        return HopResult(device=config.device.id, ingress=ingress.id, egress=segment.id,
                         result="UNKNOWN", reason="適用されたACLの定義が不足しています")
    if not policies:
        return None
    target = egress or Segment(id="ios-input-target", name="NAT前の宛先", type="interface",
                               device=config.device.id, networks=list(packet.destination_addresses))
    return evaluate_device(config.model_copy(update={"policies": policies}), ingress, target,
                           packet.protocol, packet.destination_port, packet=packet,
                           original_destination=original_destination, check_bindings=False)


def ios_forward(config: CanonicalConfig, ingress: Segment, egress: Segment, packet: Packet,
                original_destination: tuple[str, ...], received: HopResult | None,
                dnat: NatStage) -> tuple[HopResult, NatStage]:
    stage = dnat if dnat.effects else apply_nat_stage(
        config, packet, ingress, egress, "source", original_destination=original_destination)
    sent = None if stage.blocked else ios_filter(config, ingress, egress, stage.packet, original_destination)
    checks = [check for check in (received, sent) if check]
    if not checks:
        step = HopResult(device=config.device.id, ingress=ingress.id, egress=egress.id,
                         result="UNKNOWN", reason="一致する適用Policyを確認できません")
    else:
        priority = {"ALLOW": 0, "UNKNOWN": 1, "PARTIAL": 2, "DENY": 3}
        decisive = max(checks, key=lambda check: priority[check.result])
        step = decisive.model_copy(update={
            "egress": egress.id,
            "chains": [chain for check in checks for chain in check.chains],
        })
    return step, stage
