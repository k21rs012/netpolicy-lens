"""Bidirectional IPv4 translations shared by IOS and ASA-style NAT."""
from __future__ import annotations

import ipaddress

from .destination_ranges import refine_boundaries
from .models import CanonicalConfig, NATRule, Segment
from .policy_engine import evaluate_chain
from .reachability_models import NatAclMatch, NatEffect, NatStage, Packet

IOS = {"ios", "ios-xe"}
ASA = {"asa", "ftd"}
CISCO = IOS | ASA
ORDERS = {
    "source": "受信ACL → 経路検索 → 送信元NAT → 送信ACL",
    "destination": "受信ACL → 宛先NAT → 経路検索 → 送信ACL",
}


def _selector(config: CanonicalConfig, name: str, ingress: Segment, egress: Segment,
              packet: Packet, original_destination: tuple[str, ...]) -> NatAclMatch:
    # bind_acls may have cloned this list onto several filter interfaces. Use
    # each definition once, independently of any forwarding ACL bindings.
    entries = {}
    for policy in config.policies:
        if policy.enabled and policy.name == name and policy.ip_version == 4:
            key = policy.trace.line_start if policy.trace else policy.id
            entries[key] = policy.model_copy(update={
                "direction": "in", "interface": None, "chain_id": None,
                "src_segments": [], "dst_segments": [],
            })
    if not entries:
        return NatAclMatch(name=name, result="PARTIAL", reason=f"NAT用のIPv4 ACL {name} が未定義です")
    verdict = evaluate_chain(config, list(entries.values()), ingress, egress, packet.protocol,
                             packet.destination_port, packet.state, {}, source_port=packet.source_port,
                             packet=packet, original_destination=original_destination)
    result = {"ALLOW": "MATCH", "DENY": "EXCLUDED"}.get(verdict.result, "PARTIAL")
    reason = verdict.reason if verdict.policy else f"{name} / 暗黙deny"
    return NatAclMatch(name=name, result=result, reason=reason, trace=verdict.trace)


def _public(config: CanonicalConfig, value: str | None) -> str | None:
    if not value or not value.startswith("interface:"):
        return value
    name = value.partition(":")[2]
    try:
        addresses = {str(ipaddress.ip_interface(a).ip) for i in config.interfaces if i.name == name
                     for a in i.addresses if ipaddress.ip_interface(a).version == 4}
    except ValueError:
        return None
    return next(iter(addresses)) if len(addresses) == 1 else None


def _coverage(scope: tuple[str, ...], address: str | None) -> str:
    if not address or not scope:
        return "PARTIAL"
    try:
        if "-" in address:
            first, last = address.split("-", 1)
            targets = list(ipaddress.summarize_address_range(ipaddress.IPv4Address(first),
                                                              ipaddress.IPv4Address(last)))
        else:
            targets = [ipaddress.IPv4Network(address, strict=False)]
        networks = [ipaddress.IPv4Network(n, strict=False) for n in scope]
    except ValueError:
        return "PARTIAL"
    if all(any(net.subnet_of(t) for t in targets) for net in networks):
        return "FULL"
    return "PARTIAL" if any(n.overlaps(t) for n in networks for t in targets) else "NONE"


def _effect(rule: NATRule, stage: str, packet: Packet) -> NatEffect:
    return NatEffect(name=rule.name, type=rule.type, stage=stage, before=packet,
                     evaluation_order=ORDERS[stage], trace=rule.trace)


def _blocked(packet: Packet, effect: NatEffect, reason: str) -> NatStage:
    effect.note, effect.confidence = reason, "PARTIAL"
    return NatStage(packet, [effect], blocked=True)


def _static(config: CanonicalConfig, rule: NATRule, packet: Packet, stage: str) -> NatEffect | None:
    reverse = stage == "destination"
    if rule.protocol not in {"any", packet.protocol}:
        return None
    public = _public(config, rule.translated_src)
    address = public if reverse else rule.original_src
    scope = packet.destination_addresses if reverse else packet.source_addresses
    coverage = _coverage(scope, address)
    if coverage == "NONE":
        return None
    port = packet.destination_port if reverse else packet.source_port
    required = rule.translated_port if reverse else rule.original_port
    if required is not None and port is not None and required != port:
        return None
    effect = _effect(rule, stage, packet)
    if reverse:
        effect.translated_dst, effect.translated_port = rule.original_src, rule.original_port
    else:
        effect.translated_src, effect.translated_port = public, rule.translated_port
    if rule.unsupported_matches:
        effect.note = " / ".join(rule.unsupported_matches)
    elif not public:
        effect.note = "NAT変換先InterfaceのIPv4アドレスが未確定です（DHCPなど）"
    elif coverage == "PARTIAL":
        effect.note = "静的NATは指定したIP範囲の一部に一致します。IPを指定してください"
    elif required is not None and port is None:
        effect.note = "静的PATの照合には" + ("宛先" if reverse else "送信元") + "ポートが必要です"
    return effect


def _dynamic(config: CanonicalConfig, rule: NATRule, packet: Packet, ingress: Segment,
             egress: Segment, original_destination: tuple[str, ...]) -> NatEffect:
    effect = _effect(rule, "source", packet)
    if rule.type != "source":
        effect.note = " / ".join(rule.unsupported_matches) or "未対応のNAT条件です"
        return effect
    if config.device.network_os in IOS:
        effect.acl = _selector(config, rule.original_src, ingress, egress, packet, original_destination)
        if effect.acl.result == "EXCLUDED":
            effect.type = "exclude"
            effect.note = "NAT対象外です。転送可否は別途ACLで評価します"
            effect.after = packet
            return effect
        if effect.acl.result != "MATCH":
            effect.note = "NAT用ACLの条件または適用順を確認してください" if effect.acl.trace else effect.acl.reason
            return effect
    elif _coverage(packet.source_addresses, rule.original_src) != "FULL":
        effect.note = "送信元の一部だけがNAT対象です。送信元IPを指定してください"
        return effect
    if rule.unsupported_matches:
        effect.note = " / ".join(rule.unsupported_matches)
    else:
        effect.translated_src = _public(config, rule.translated_src)
        if not effect.translated_src:
            effect.note = "NAT変換先InterfaceのIPv4アドレスが未確定です（DHCPなど）"
        elif rule.dynamic_port and packet.protocol not in {"tcp", "udp"}:
            effect.note = "TCP/UDP以外の動的PATは識別子の変換を確定できません"
    return effect


def _apply(packet: Packet, rule: NATRule, effect: NatEffect) -> NatStage:
    if effect.note:
        return _blocked(packet, effect, effect.note)
    if packet.state != "new":
        return _blocked(packet, effect, "既存セッションのNAT対応表は未取得です")
    reverse = effect.stage == "destination"
    endpoint = "destination" if reverse else "source"
    value = effect.translated_dst if reverse else effect.translated_src
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        return _blocked(packet, effect, "NAT変換先アドレスを特定できません")
    updates = {endpoint + "_addresses": (f"{address}/32",)}
    if effect.translated_port is not None:
        updates[endpoint + "_port"] = effect.translated_port
    elif rule.dynamic_port:
        updates["source_port"] = None
        effect.confidence = "PARTIAL"
        effect.note = "動的PATの送信元ポートは実セッション情報が必要です"
    effect.after = packet.model_copy(update=updates)
    effect.applied = True
    return NatStage(effect.after, [effect], expected_egress=tuple(rule.in_interfaces) if reverse else ())


def cisco_nat_stage(config: CanonicalConfig, packet: Packet, ingress: Segment, egress: Segment | None,
                    stage: str, original_destination: tuple[str, ...]) -> NatStage:
    if not config.nat or packet.ip_version == 6:
        return NatStage(packet)
    result = _lookup(config, packet, ingress, egress, stage, original_destination)
    if config.device.network_os in ASA:
        for effect in result.effects:
            effect.evaluation_order = "宛先NAT → 実アドレス・ポートでACL評価 → 送信元NAT"
    return result


def _lookup(config: CanonicalConfig, packet: Packet, ingress: Segment, egress: Segment | None,
            stage: str, original_destination: tuple[str, ...]) -> NatStage:
    reverse = stage == "destination"
    asa = config.device.network_os in ASA
    incoming = {i.name for i in config.interfaces if i.segment_id == ingress.id}
    outgoing = {i.name for i in config.interfaces if egress and i.segment_id == egress.id}
    static, dynamic, excluded = [], [], []
    public_target = None
    for rule in config.nat:
        if rule.disabled:
            continue
        if rule.semantics_version < 1:
            effect = _effect(rule, rule.stage or stage, packet)
            effect.translated_src, effect.translated_dst = rule.translated_src, rule.translated_dst
            effect.translated_port = rule.translated_port
            return _blocked(packet, effect, "旧NATモデルです。configを再取り込みしてください")
        if rule.stage == "destination" or not rule.in_interfaces or not rule.out_interfaces:
            return _blocked(packet, _effect(rule, stage, packet),
                            " / ".join(rule.unsupported_matches) or "NATの適用方向を確認できません")
        if reverse:
            if not incoming.intersection(rule.out_interfaces):
                continue
            public = _public(config, rule.translated_src)
            if not public and rule.translated_src and rule.translated_src.startswith("interface:"):
                public_target = rule
            if public:
                coverage = _coverage(packet.destination_addresses, public)
                if coverage == "PARTIAL":
                    refine_boundaries(original_destination, packet.destination_addresses, [public])
                if coverage != "NONE":
                    public_target = rule
            if rule.type != "static":
                continue
        elif not (incoming.intersection(rule.in_interfaces) and outgoing.intersection(rule.out_interfaces)):
            continue
        if ingress.vrf or (egress and egress.vrf):
            return _blocked(packet, _effect(rule, stage, packet), "VRFを含むNATは未対応です")
        if rule.type == "static":
            effect = _static(config, rule, packet, stage)
            if effect:
                if asa:
                    return _apply(packet, rule, effect)
                static.append((rule, effect))
        elif egress:
            if asa:
                if _coverage(packet.source_addresses, rule.original_src) == "NONE":
                    continue
                effect = _dynamic(config, rule, packet, ingress, egress, original_destination)
                return _apply(packet, rule, effect)
            dynamic.append(rule)

    # Static mappings are installed independently of ACL-based dynamic rules.
    matches = static
    if not matches and egress:
        for rule in dynamic:
            effect = _dynamic(config, rule, packet, ingress, egress, original_destination)
            if effect.type == "exclude":
                excluded.append(effect)
            else:
                matches.append((rule, effect))
    if len(matches) > 1:
        for _, effect in matches:
            effect.confidence = "PARTIAL"
            effect.note = "複数のNAT候補が重なり、変換先を確定できません"
        return NatStage(packet, [*excluded, *(effect for _, effect in matches)], blocked=True)
    if matches:
        result = _apply(packet, *matches[0])
        result.effects = [*excluded, *result.effects]
        return result
    if public_target:
        reason = ("NAT変換先InterfaceのIPv4アドレスが未確定です（DHCPなど）"
                  if not _public(config, public_target.translated_src)
                  else "公開IPに一致する静的変換がありません。動的NATの対応表と機器自身宛ての処理は未確認です")
        return _blocked(packet, _effect(public_target, stage, packet), reason)
    return NatStage(packet, excluded)
