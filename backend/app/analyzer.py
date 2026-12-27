from __future__ import annotations

import ipaddress

from .models import CanonicalConfig, Confidence, MatrixCell, Policy, Segment
from .networks import segment_networks as parse_segment_networks
from .policy_utils import (
    DEFINITION_ONLY_NETWORK_OSES, Coverage, condition_note, interface_coverage, interface_scope,
    policy_chain_key, policy_order, service_labels,
)


def _is_any(value: str) -> bool:
    return value.lower() in {"any", "*"}


def _network_coverage(policy_values: list[str], segment: Segment) -> Coverage:
    """Return how much of a segment is covered by policy address values.

    Names that were not resolved to a network are deliberately PARTIAL rather
    than treated as an exact match. This prevents an object-scoped rule from
    turning an entire zone or VLAN green in the matrix.
    """
    if any(_is_any(value) for value in policy_values): return "FULL"
    policy_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    wildcards: list[tuple[int, int]] = []
    unresolved = False
    for value in policy_values:
        try:
            if value.startswith("wildcard:"):
                _, base, bits = value.split(":")
                wildcards.append((int(ipaddress.IPv4Address(base)), ~int(ipaddress.IPv4Address(bits))))
            else:
                policy_networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            if "-" in value:
                first, last = value.split("-", 1)
                try:
                    policy_networks.extend(ipaddress.summarize_address_range(
                        ipaddress.ip_address(first), ipaddress.ip_address(last)))
                    continue
                except ValueError:
                    pass
            unresolved = True
    if not segment.networks:
        return "PARTIAL" if policy_values else "NONE"
    segment_networks = parse_segment_networks(segment)
    if not segment_networks: return "PARTIAL" if policy_values else "NONE"
    overlap = False; fully_covered = True
    for segment_network in segment_networks:
        compatible = [network for network in policy_networks if network.version == segment_network.version]
        fixed = int(segment_network.netmask)
        possible = [mask for base, mask in wildcards if segment_network.version == 4
                    and not ((int(segment_network.network_address) ^ base) & fixed & mask)]
        if possible:
            overlap = True
        if (any(not (mask & int(segment_network.hostmask)) for mask in possible)
                or any(segment_network.subnet_of(network) for network in compatible)):
            overlap = True
        else:
            fully_covered = False
            if any(segment_network.overlaps(network) for network in compatible): overlap = True
    if fully_covered and not unresolved: return "FULL"
    if overlap or unresolved: return "PARTIAL"
    return "NONE"


def policy_coverage(policy: Policy, src: Segment, dst: Segment) -> Coverage:
    # Until topology/path analysis is available, implicit address matches are
    # evaluated only inside the policy-owning device. This prevents an `any`
    # rule on one device from appearing to permit unrelated remote segments.
    if policy.src_segments and src.id not in policy.src_segments: return "NONE"
    if policy.dst_segments and dst.id not in policy.dst_segments: return "NONE"
    if not policy.src_segments and src.device != policy.device: return "NONE"
    if not policy.dst_segments and dst.device != policy.device: return "NONE"
    if policy.ip_version:
        for segment in (src, dst):
            if segment.networks and not any(ipaddress.ip_network(n, strict=False).version == policy.ip_version for n in segment.networks):
                return "NONE"
    src_coverage = _network_coverage(policy.src, src)
    dst_coverage = _network_coverage(policy.dst, dst)
    if policy.src_negate: src_coverage = {"FULL": "NONE", "NONE": "FULL", "PARTIAL": "PARTIAL"}[src_coverage]
    if policy.dst_negate: dst_coverage = {"FULL": "NONE", "NONE": "FULL", "PARTIAL": "PARTIAL"}[dst_coverage]
    if "NONE" in (src_coverage, dst_coverage): return "NONE"
    return "PARTIAL" if "PARTIAL" in (src_coverage, dst_coverage) else "FULL"


def effective_policies(policies: list[Policy], src: Segment, dst: Segment, *, ordered: bool = False,
                       members: dict[str, list[set[str]]] | None = None) -> list[tuple[Policy, Coverage, list[str]]]:
    """Apply first-match semantics per policy chain and exact service label."""
    seen: set[tuple[tuple[str, ...], str]] = set()
    effective: list[tuple[Policy, Coverage, list[str]]] = []
    candidates = policies if ordered else sorted((item for item in policies if item.enabled),
                         key=lambda item: (item.device, policy_chain_key(item), policy_order(item)))
    for policy in candidates:
        if not policy.entrypoint:
            continue
        if policy.chain_id and policy.chain_id.startswith("vyos:"):
            hook = "input" if dst.type == "local" else "output" if src.type == "local" else "forward"
            name = policy.chain_id.split(":", 2)[-1]
            if name.startswith("base-") and name != f"base-{hook}":
                continue
        scope = interface_coverage(policy, src.id, dst.id, members or {})
        if scope == "NONE":
            continue
        coverage = policy_coverage(policy, src, dst)
        if coverage == "NONE": continue
        if scope == "PARTIAL": coverage = "PARTIAL"
        if policy.action in {"continue", "return"} or not policy.terminal:
            continue
        chain = policy_chain_key(policy); labels: list[str] = []
        for label in service_labels(policy):
            key = chain, label
            if key in seen: continue
            seen.add(key); labels.append(label)
        if labels: effective.append((policy, coverage, labels))
    return effective


def build_matrix(configs: list[CanonicalConfig], source_ids: list[str] | None = None,
                 destination_ids: list[str] | None = None) -> list[MatrixCell]:
    segments = [s for cfg in configs for s in cfg.segments]
    members = interface_scope([iface for cfg in configs for iface in cfg.interfaces])
    policies = [p for cfg in configs for p in cfg.policies
                if not (p.direction == "unknown" and cfg.device.network_os in DEFINITION_ONLY_NETWORK_OSES)]
    policies = sorted((p for p in policies if p.enabled),
                      key=lambda p: (p.device, policy_chain_key(p), policy_order(p)))
    device_segments: dict[str, list[str]] = {}
    for segment in segments:
        device_segments.setdefault(segment.device, []).append(segment.id)
    by_source: dict[str, list[Policy]] = {}
    for policy in policies:
        keys = policy.src_segments or device_segments.get(policy.device, [])
        for key in keys:
            by_source.setdefault(key, []).append(policy)
    source_set = set(source_ids) if source_ids is not None else None
    destination_set = set(destination_ids) if destination_ids is not None else None
    sources = segments if source_set is None else [s for s in segments if s.id in source_set]
    destinations = segments if destination_set is None else [s for s in segments if s.id in destination_set]
    cells: list[MatrixCell] = []
    for src in sources:
        for dst in destinations:
            if src.is_nat_endpoint:
                cells.append(MatrixCell(source=src.id, destination=dst.id, result="UNKNOWN",
                                        reason="NAT公開IPは宛先専用です。Sourceには入口Interfaceを指定してください"))
                continue
            if src.id == dst.id:
                cells.append(MatrixCell(source=src.id, destination=dst.id, result="SAME_SEGMENT")); continue
            matching = effective_policies(by_source.get(src.id, []), src, dst, ordered=True, members=members)
            if not matching:
                cells.append(MatrixCell(source=src.id, destination=dst.id, result="UNKNOWN"))
                continue
            allowed = [label for policy, _, labels in matching if policy.action == "permit" for label in labels]
            denied = [label for policy, _, labels in matching if policy.action in ("deny", "reject", "restrict") for label in labels]
            # A deny in any applied chain overrides a permit for that same
            # service; keep mixed services as PARTIAL.
            allowed = [label for label in allowed if label not in denied]
            partial = any(coverage == "PARTIAL" or policy.confidence != Confidence.EXACT
                          or any(s.unresolved for s in policy.services)
                          or policy.unsupported_matches or policy.icmp_type is not None
                          for policy, coverage, _ in matching)
            result = "PARTIAL" if partial or allowed and denied else "ALLOW" if allowed else "DENY" if denied else "UNKNOWN"
            notes = {}
            for policy, _, _ in matching:
                if note := condition_note(policy):
                    notes[policy.id] = note
                elif interface_coverage(policy, src.id, dst.id, members) == "PARTIAL":
                    notes[policy.id] = "適用インターフェースを特定できません"
            traces = [{"device": policy.device, "interface": policy.interface, "policy": policy.name, "sequence": policy.sequence,
                       "action": policy.action, "service": ", ".join(labels), "coverage": coverage,
                       **({"reason": notes[policy.id]} if policy.id in notes else {}),
                       "trace": policy.trace.model_dump() if policy.trace else None} for policy, coverage, labels in matching]
            cells.append(MatrixCell(source=src.id, destination=dst.id, result=result, allowed=list(dict.fromkeys(allowed)),
                                    reason="設定上の候補です。" + "。".join(dict.fromkeys(notes.values())) if notes else None,
                                    denied=list(dict.fromkeys(denied)), policy_ids=[policy.id for policy, _, _ in matching], traces=traces))
    return cells
