from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .models import Trace


PublicVerdict = Literal["ALLOW", "DENY", "PARTIAL", "UNKNOWN", "NO_ROUTE", "SAME_SEGMENT"]
ChainVerdictValue = Literal["ALLOW", "DENY", "PARTIAL", "UNKNOWN", "RETURN"]


class TopologyNode(BaseModel):
    id: str
    entity_id: str
    type: Literal["device", "segment"]
    label: str
    subtitle: str
    vendor: str | None = None
    network_os: str | None = None
    device: str | None = None
    segment_type: str | None = None
    destination_only: bool = False
    networks: list[str] = Field(default_factory=list)


class TopologyEdge(BaseModel):
    id: str
    source: str
    target: str
    type: Literal["owns", "adjacent"]
    label: str
    confidence: Literal["EXACT", "INFERRED"]


class TopologySummary(BaseModel):
    devices: int = 0
    segments: int = 0
    adjacencies: int = 0


class TopologyData(BaseModel):
    nodes: list[TopologyNode] = Field(default_factory=list)
    edges: list[TopologyEdge] = Field(default_factory=list)
    summary: TopologySummary = Field(default_factory=TopologySummary)


class NatAclMatch(BaseModel):
    name: str
    result: Literal["MATCH", "EXCLUDED", "PARTIAL"]
    reason: str
    trace: Trace | None = None


class NatEffect(BaseModel):
    acl: NatAclMatch | None = None
    name: str
    type: str
    translated_src: str | None = None
    translated_dst: str | None = None
    translated_port: int | None = None
    stage: Literal["source", "destination"] | None = None
    applied: bool = False
    before: Packet | None = None
    after: Packet | None = None
    evaluation_order: str | None = None
    confidence: Literal["EXACT", "PARTIAL"] = "EXACT"
    note: str | None = None
    trace: Trace | None = None


class ChainVerdict(BaseModel):
    result: ChainVerdictValue
    reason: str
    policy: str | None = None
    trace: Trace | None = None
    chain: str | None = None


class Packet(BaseModel):
    """A host or address range query; never an invented representative IP."""

    model_config = ConfigDict(frozen=True)
    source_addresses: tuple[str, ...] = ()
    destination_addresses: tuple[str, ...] = ()
    protocol: str
    source_port: int | None = None
    destination_port: int | None = None
    ip_version: Literal[4, 6] | None = None
    state: str = "new"
    icmp_type: int | None = Field(default=None, ge=0, le=255)


@dataclass
class NatStage:
    packet: Packet
    effects: list[NatEffect] = field(default_factory=list)
    blocked: bool = False
    expected_egress: tuple[str, ...] = ()


class FlowState(BaseModel):
    model_config = ConfigDict(frozen=True)
    original: Packet
    current: Packet


class HopResult(BaseModel):
    device: str
    ingress: str
    egress: str
    result: Literal["ALLOW", "DENY", "PARTIAL", "UNKNOWN", "NO_ROUTE"]
    reason: str
    policy: str | None = None
    trace: Trace | None = None
    chains: list[ChainVerdict] = Field(default_factory=list)
    route: str | None = None
    next_hop: str | None = None
    nat: list[NatEffect] = Field(default_factory=list)
    flow: FlowState | None = None
    packet_in: Packet | None = None
    packet_out: Packet | None = None


class PathResult(BaseModel):
    destination_ranges: list[str] = Field(default_factory=list)
    result: PublicVerdict
    path: list[str] = Field(default_factory=list)
    steps: list[HopResult] = Field(default_factory=list)
    route_reason: str | None = None
    flow: FlowState | None = None


class ReachabilityResult(BaseModel):
    nat_preview: list[NatEffect] = Field(default_factory=list)
    source_mode: Literal["segment", "ingress"] = "segment"
    ingress_acl: HopResult | None = None
    paths: list[PathResult] = Field(default_factory=list)
    paths_complete: bool = True
    source: str
    destination: str
    protocol: str
    port: int | None = None
    source_port: int | None = None
    ip_version: Literal[4, 6] | None = None
    state: str = "new"
    icmp_type: int | None = Field(default=None, ge=0, le=255)
    assume_session: bool = False
    result: PublicVerdict
    path: list[str] = Field(default_factory=list)
    steps: list[HopResult] = Field(default_factory=list)
    route_reason: str | None = None
    topology: TopologyData
    flow: FlowState | None = None
