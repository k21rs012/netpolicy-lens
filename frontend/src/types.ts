export type Result =
  | "ALLOW"
  | "DENY"
  | "PARTIAL"
  | "UNKNOWN"
  | "SAME_SEGMENT"
  | "NO_ROUTE";
export interface Segment {
  id: string;
  name: string;
  type: string;
  device: string;
  networks: string[];
  vlan_id?: number;
}
export interface Trace {
  nat?: NatEffect[];
  preview?: boolean;
  path_index?: number;
  path_result?: Result;
  device: string;
  interface?: string;
  policy: string;
  sequence: number | null;
  action: string;
  service: string;
  result?: Result;
  reason?: string;
  route?: string;
  next_hop?: string | null;
  trace?: { source_file: string; line_start: number; raw_config: string };
}
export interface Cell {
  destination_ranges?: { addresses: string[]; result: Result; protocol: string; path_index: number; reason?: string }[];
  evaluation?: "policy_summary" | "path";
  query?: string | null;
  reason?: string | null;
  source: string;
  destination: string;
  result: Result;
  allowed: string[];
  denied: string[];
  policy_ids: string[];
  traces: Trace[];
}
export interface MatrixData {
  ip_version?: 4 | 6 | null;
  protocol?: string | null;
  port?: number | null;
  window?: { source_ids: string[]; destination_ids: string[]; total_cells: number; complete: boolean };
  evaluation?: "policy_summary" | "path";
  snapshot_id: string | null;
  segments: Segment[];
  cells: Cell[];
}
export interface Device {
  id: string;
  hostname: string;
  vendor: string;
  network_os: string;
  platform?: string;
  source_file: string;
  site?: string;
  confidence: number;
  counts: Record<string, number>;
}
export interface ParserWarning {
  device: string;
  line: number;
  config: string;
  reason: string;
  parser: string;
  kind?: "warning" | "unsupported";
}
export interface ConfigObject {
  device?: string;
  id?: string | number;
  name?: string;
  destination?: string;
  description?: string | null;
  action?: string;
  type?: string;
  interface?: string | null;
  trace?: { raw_config: string } | null;
}

export interface DeviceDetail {
  device: Omit<Device, "counts">;
  interfaces: (ConfigObject & { name: string; addresses: string[] })[];
  vlans: (ConfigObject & { id: number; name: string })[];
  segments: Segment[];
  zones: (ConfigObject & { name: string; interfaces: string[] })[];
  routes: (ConfigObject & { destination: string; next_hop: string | null })[];
  policies: Policy[];
  nat: (ConfigObject & { name: string; type: string })[];
  address_objects: (ConfigObject & { name: string; values: string[] })[];
  service_objects: (ConfigObject & { name: string; protocol: string; ports: string[] })[];
  warnings: ParserWarning[];
  unsupported: ParserWarning[];
}
export interface Policy {
  nat_usage?: { inside: string[]; outside: string[] };
  src_segments?: string[];
  dst_segments?: string[];
  jump_target?: string | null;
  direction?: string;
  confidence?: string;
  enabled?: boolean;
  ip_version?: 4 | 6 | null;
  src_ports?: string[];
  src_negate?: boolean;
  dst_negate?: boolean;
  states?: string[];
  unsupported_matches?: string[];
  id: string;
  device: string;
  name: string;
  sequence: number;
  src: string[];
  dst: string[];
  protocol: string[];
  services?: { protocol: string; src_ports: string[]; dst_ports: string[]; unresolved?: string | null }[];
  service_negate?: boolean;
  icmp_type?: number | null;
  dst_ports: string[];
  action: string;
  interface?: string;
  from_zone?: string;
  to_zone?: string;
  trace?: { source_file: string; line_start: number; raw_config: string };
}
export interface Capability {
  parser_id: string;
  label: string;
  interfaces: boolean;
  vlans: boolean;
  zones: boolean;
  routes: boolean;
  acl: boolean;
  firewall_policy: boolean;
  nat: boolean;
  ipv6: boolean;
  status: string;
}
export interface Snapshot {
  restored_from?: { id: string; name: string; created_at: string; parser_version: string } | null;
  id: string;
  name: string;
  created_at: string;
  parser_version: string;
  device_count: number;
}
export interface CommunicationDiff {
  before_ranges?: Cell["destination_ranges"];
  after_ranges?: Cell["destination_ranges"];
  before_reason?: string | null;
  after_reason?: string | null;
  source: string;
  destination: string;
  source_label: string;
  destination_label: string;
  source_device: string;
  destination_device: string;
  before_result: Result | null;
  after_result: Result | null;
  new_allow: string[];
  new_deny: string[];
  removed_allow: string[];
  removed_deny: string[];
  after_traces: Trace[];
}
export interface ObjectDiff {
  change: "ADDED" | "REMOVED" | "CHANGED";
  kind: string;
  key: string;
  before: ConfigObject | null;
  after: ConfigObject | null;
  fields: { field: string; before: unknown; after: unknown }[];
}
export interface DiffData {
  evaluation?: "path" | "policy_summary";
  ip_version?: 4 | 6 | null;
  protocol?: string | null;
  port?: number | null;
  before: Snapshot;
  after: Snapshot;
  summary: {
    new_allow: number;
    new_deny: number;
    removed_allow: number;
    added_rules: number;
    removed_rules: number;
    changed_rules: number;
    network_changes: number;
  };
  communications: CommunicationDiff[];
  policies: ObjectDiff[];
  network: ObjectDiff[];
}
export interface TopologyNode {
  id: string;
  entity_id: string;
  type: "device" | "segment";
  label: string;
  subtitle: string;
  vendor?: string;
  network_os?: string;
  device?: string;
  segment_type?: string;
  destination_only?: boolean;
  networks?: string[];
}
export interface TopologyEdge {
  id: string;
  source: string;
  target: string;
  type: "owns" | "adjacent";
  label: string;
  confidence: "EXACT" | "INFERRED";
}
export interface TopologyData {
  snapshot_id: string | null;
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  summary: { devices: number; segments: number; adjacencies: number };
}
export interface Packet {
  source_addresses: string[];
  destination_addresses: string[];
  protocol: string;
  source_port: number | null;
  destination_port: number | null;
  ip_version: 4 | 6 | null;
  state: string;
  icmp_type?: number | null;
}
export interface FlowState {
  original: Packet;
  current: Packet;
}
export interface NatEffect {
  acl?: {
    name: string;
    result: "MATCH" | "EXCLUDED" | "PARTIAL";
    reason: string;
    trace?: Trace["trace"] | null;
  } | null;
  trace?: Trace["trace"] | null;
  name: string;
  type: string;
  translated_src?: string;
  translated_dst?: string;
  translated_port?: number;
  stage?: "source" | "destination";
  applied?: boolean;
  before?: Packet | null;
  after?: Packet | null;
  evaluation_order?: string;
  confidence: "EXACT" | "PARTIAL";
  note?: string;
}
export interface ReachabilityStep {
  packet_in?: Packet | null;
  packet_out?: Packet | null;
  flow?: FlowState | null;
  device: string;
  ingress: string;
  egress: string;
  result: Result;
  reason: string;
  policy: string | null;
  route?: string;
  next_hop?: string | null;
  nat?: NatEffect[];
  chains?: { result: Result; reason: string; policy: string | null; chain?: string; trace?: Trace["trace"] | null }[];
  trace?: {
    source_file: string;
    line_start: number;
    line_end: number;
    raw_config: string;
  } | null;
}
export interface ReachabilityPath {
  destination_ranges?: string[];
  result: Result;
  path: string[];
  steps: ReachabilityStep[];
  flow?: FlowState | null;
  route_reason?: string | null;
}
export interface ReachabilityData {
  nat_preview?: NatEffect[];
  source_mode?: "segment" | "ingress";
  ingress_acl?: ReachabilityStep | null;
  paths?: ReachabilityPath[];
  paths_complete?: boolean;
  flow?: FlowState | null;
  snapshot_id: string | null;
  source: string;
  destination: string;
  protocol: string;
  port: number | null;
  source_port: number | null;
  ip_version: 4 | 6 | null;
  state: string;
  icmp_type?: number | null;
  assume_session: boolean;
  result: Result;
  path: string[];
  steps: ReachabilityStep[];
  topology: TopologyData;
  route_reason?: string | null;
}

export type ImportPreview = {
  source_file: string;
  detected: { parser_id: string; confidence: number } | null;
  candidates: { parser_id: string; confidence: number }[];
  needs_confirmation: boolean;
};

export interface ImportResult {
  snapshot_id: string;
  imported: Omit<Device, "counts">[];
  errors: { source_file: string; error: string }[];
}
