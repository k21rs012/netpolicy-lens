"""Bounded, branch-local traversal shared by NAT and ordinary static paths."""
from __future__ import annotations

import ipaddress
from collections import deque
from typing import NamedTuple

from .models import CanonicalConfig
from .nat_pipeline import apply_nat_stage, NatStage
from .cisco_nat import ASA, IOS
from .ios_forwarding import ios_filter, ios_forward
from .policy_engine import evaluate_device
from .fortios_policy import fortios_policy_view
from .reachability_models import FlowState, HopResult, Packet, PathResult, PublicVerdict, TopologyData
from .path_topology import PathTopology, contains
from .path_results import aggregate_paths, path_verdict
from .routing import RouteCandidate, route_candidates
from .destination_ranges import refine_destination
from .topology_graph import segment_node

MAX_PATHS = 128
MAX_STATES = 2048
MAX_HOPS = 32


class TraversalState(NamedTuple):
    segment_id: str
    packet: Packet
    path: list[str]
    steps: list[HopResult]
    used_devices: frozenset[str]
    routing_uncertain: bool


def trace_paths(configs: list[CanonicalConfig], source: str, destination: str,
                flow: FlowState, topology: TopologyData, assume_session: bool, *, context=None) -> dict:
    graph = context.graph(flow.current.ip_version) if context else PathTopology(configs, topology, flow.current.ip_version)
    segments, devices, adjacent = graph.segments, graph.devices, graph.adjacent
    # Do not deduplicate converging branches: they can carry different policy
    # history or NAT state even when they share the same segment and packet.
    queue = deque([TraversalState(source, flow.current, [segment_node(source)], [], frozenset(), False)])
    paths: list[PathResult] = []
    complete = True
    states = 0

    def finish(verdict: PublicVerdict, packet: Packet, path: list[str], steps: list[HopResult], reason: str | None = None):
        paths.append(PathResult(result=verdict, flow=FlowState(original=flow.original, current=packet),
                          path=path, steps=steps, route_reason=reason))

    while queue:
        if len(paths) >= MAX_PATHS or states >= MAX_STATES:
            complete = False
            break
        sid, packet, path, steps, used, uncertain = queue.popleft()
        states += 1
        ingress = segments[sid]
        if steps and not steps[-1].next_hop and sid == destination and packet.destination_addresses == flow.original.destination_addresses:
            finish(path_verdict(steps, uncertain), packet, path, steps)
            continue
        if ingress.device in used:
            finish("UNKNOWN", packet, path, steps, "経路がループしています")
            continue
        if len(steps) >= MAX_HOPS:
            complete = False
            finish("PARTIAL", packet, path, steps, "経路のhop数上限に達しました")
            continue
        config = devices[ingress.device]
        device_path = [*path, f"device:{config.device.id}"]
        ios = config.device.network_os in IOS and any(not r.disabled for r in config.nat) and packet.ip_version == 4
        received = ios_filter(config, ingress, None, packet, flow.original.destination_addresses) if ios else None
        if received and received.result == "DENY":
            received.packet_in = received.packet_out = packet
            received.flow = FlowState(original=flow.original, current=packet)
            received.route = "受信ACLで拒否（NAT・経路検索前）"
            verdict = "PARTIAL" if uncertain or any(s.result != "ALLOW" for s in steps) else "DENY"
            finish(verdict, packet, device_path, [*steps, received])
            continue
        dnat = NatStage(packet) if ingress.type == "local" else apply_nat_stage(config, packet, ingress, None, "destination", original_destination=flow.original.destination_addresses)
        routed_packet = dnat.packet
        target = segments[destination].model_copy(update={"id": "current-target", "device": "", "networks": list(routed_packet.destination_addresses)})
        if dnat.blocked:
            reason = dnat.effects[-1].note or "NAT unresolved"
            step = HopResult(device=config.device.id, ingress=sid, egress=sid, result="PARTIAL", reason=reason,
                             nat=dnat.effects, chains=received.chains if received else [], packet_in=packet, packet_out=packet,
                             flow=FlowState(original=flow.original, current=packet))
            finish("PARTIAL", packet, device_path, [*steps, step], reason)
            continue
        refine_destination(config, ingress.vrf, flow.original.destination_addresses,
                           routed_packet.destination_addresses)
        candidates = route_candidates(config, target, ingress, packet.ip_version)
        inferred = candidates is None
        if inferred:
            candidates = [RouteCandidate(s.id, "routing evidence unavailable") for s in config.segments
                          if s.vrf == ingress.vrf and s.id != sid and s.type != "local" and not s.is_nat_endpoint
                          and graph.inferred_reaches(s.id, destination, used | {config.device.id})]
        if not candidates and dnat.effects:
            candidates = [RouteCandidate(None, "NAT変換後の宛先への経路を確認できません", result="NO_ROUTE")]
        if not candidates:
            finish("NO_ROUTE", routed_packet, device_path, steps, "NO_ROUTE: 宛先への経路を確認できません")
            continue
        for candidate in candidates:
            if len(paths) >= MAX_PATHS:
                complete = False
                break
            if candidate.result:
                if candidate.truncated:
                    complete = False
                step = HopResult(device=config.device.id, ingress=sid, egress=sid, result=candidate.result, reason=candidate.evidence,
                                 route=candidate.evidence, next_hop=candidate.next_hop, nat=dnat.effects,
                                 chains=received.chains if received else [], packet_in=packet,
                                 packet_out=routed_packet, flow=FlowState(original=flow.original, current=routed_packet))
                finish(candidate.result, routed_packet, device_path, [*steps, step], candidate.evidence)
                continue
            egress = segments[candidate.egress]
            if dnat.expected_egress and not any(
                i.name in dnat.expected_egress and i.segment_id == egress.id for i in config.interfaces
            ):
                reason = "宛先NAT後の経路とNATルールの内側Interfaceが一致しません"
                tentative = [effect.model_copy(update={
                    "applied": False, "after": None, "confidence": "PARTIAL", "note": reason,
                }) for effect in dnat.effects]
                step = HopResult(device=config.device.id, ingress=sid, egress=egress.id,
                                 result="PARTIAL", reason=reason, route=candidate.evidence, nat=tentative,
                                 chains=received.chains if received else [], packet_in=packet, packet_out=packet,
                                 flow=FlowState(original=flow.original, current=packet))
                finish("PARTIAL", packet, device_path, [*steps, step], reason)
                continue
            if ios:
                step, stage = ios_forward(config, ingress, egress, packet,
                                         flow.original.destination_addresses, received, dnat)
            else:
                policy_config = fortios_policy_view(config, dnat.effects)
                step = evaluate_device(policy_config, ingress, egress, routed_packet.protocol, routed_packet.destination_port,
                                       routed_packet.state, assume_session, routed_packet.source_port, routed_packet.ip_version,
                                       packet=routed_packet, original_destination=flow.original.destination_addresses)
                skip_snat = (step.result == "DENY" or egress.type == "local"
                             or (config.device.network_os in ASA and dnat.effects))
                stage = NatStage(routed_packet) if skip_snat else apply_nat_stage(
                    config, routed_packet, ingress, egress, "source", step.policy,
                    original_destination=flow.original.destination_addresses)
            next_packet = stage.packet
            step.flow = FlowState(original=flow.original, current=next_packet if ios else routed_packet)
            step.packet_in, step.packet_out = packet, next_packet
            step.route, step.next_hop = candidate.evidence, candidate.next_hop
            step.nat = stage.effects if ios else [*dnat.effects, *stage.effects]
            next_path = [*device_path, segment_node(egress.id)]
            next_steps = [*steps, step]
            branch_uncertain = uncertain or inferred
            if step.result == "DENY":
                result = "PARTIAL" if uncertain or any(s.result in {"PARTIAL", "UNKNOWN"} for s in steps) else "DENY"
                finish(result, next_packet, next_path, next_steps)
                continue
            if egress.type == "local":
                finish(path_verdict(next_steps, branch_uncertain), routed_packet, next_path, next_steps)
                continue
            if stage.blocked:
                step.result = "PARTIAL"
                if stage.effects:
                    step.reason = stage.effects[-1].note or "NAT unresolved"
                finish("PARTIAL", next_packet, next_path, next_steps, step.reason)
                continue
            if any(e.confidence == "PARTIAL" for e in step.nat) and step.result == "ALLOW":
                step.result, step.reason = "PARTIAL", "NATの動的port割り当ては未確定です"
            translated = next_packet.destination_addresses != flow.original.destination_addresses
            if not candidate.next_hop and ((not translated and egress.id == destination) or (translated and contains(egress, next_packet.destination_addresses))):
                finish(path_verdict(next_steps, branch_uncertain), next_packet, next_path, next_steps)
                continue
            # A directly connected destination LAN is already the endpoint;
            # other routers sharing that LAN are not ECMP forwarding options.
            if not candidate.next_hop and destination in adjacent[egress.id] and contains(egress, next_packet.destination_addresses):
                finish(path_verdict(next_steps, branch_uncertain), next_packet,
                       [*next_path, segment_node(destination)], next_steps)
                continue
            gateway = candidate.next_hop
            if not gateway and candidate.evidence == "connected" and len(next_packet.destination_addresses) == 1:
                target_network = ipaddress.ip_network(next_packet.destination_addresses[0])
                if target_network.num_addresses == 1 and segments[destination].type == "local":
                    gateway = str(target_network.network_address)
            neighbors, unknown_gateway = graph.peers(egress, gateway)
            if not neighbors:
                finish("UNKNOWN" if gateway else "NO_ROUTE", next_packet, next_path, next_steps,
                       "next-hopに対応する機器を確認できません" if gateway else "NO_ROUTE: 出口から宛先への接続を確認できません")
            for neighbor in neighbors:
                if len(queue) + states >= MAX_STATES:
                    complete = False
                    break
                queue.append(TraversalState(neighbor, next_packet, [*next_path, segment_node(neighbor)], next_steps,
                              used | {config.device.id}, branch_uncertain or unknown_gateway))
    if not paths:
        finish("UNKNOWN" if not complete else "NO_ROUTE", flow.current, [], [], "宛先への経路を確認できません")
    return aggregate_paths(paths, complete)
