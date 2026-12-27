import { contains, ipRange, isAny, matchingServices, matchesAddress, matchesPort, portRanges } from "./policySearch";
import type { IpRange, PortRange, RuleFilters } from "./policySearch";
import type { Policy, Segment } from "./types";

export const defaultPath = {
  src: "", dst: "", sourceIp: "", destinationIp: "", protocol: "tcp", port: "443", sourcePort: "",
  ipVersion: "4", icmpType: "8", state: "new", assumeSession: false,
};
export type PathConditions = typeof defaultPath;
export type RuleSelection = { rule: Policy; filters: RuleFilters };
type PathSegment = Pick<Segment, "id" | "networks" | "type"> & { destinationOnly?: boolean };
type InputField = Exclude<keyof PathConditions, "assumeSession">;
type RulePath = {
  label: string;
  conditions: PathConditions;
  notes: string[];
  hints: Partial<Record<InputField, string>>;
};
export const portProtocols = ["tcp", "udp", "sctp"];
export const pathStates = ["new", "established", "related", "invalid", "untracked"];

function single<T>(values: T[]) {
  return values.length === 1 ? values[0] : undefined;
}

function endpoint(values: string[], negate: boolean | undefined, filter: string, query?: IpRange) {
  if (negate) return;
  const selected = ipRange(filter);
  if (selected?.host && matchesAddress(values, selected)) return selected;
  if (query?.host && (!selected || contains(selected, query)) && matchesAddress(values, query)) return query;
  return values.length === 1 ? ipRange(values[0]) : undefined;
}

function segmentFor(segments: PathSegment[], bindings: string[] = [], target?: IpRange, ingress = false) {
  const bound = segments.filter(s => bindings.includes(s.id));
  const only = single(bound);
  // A bound ingress may receive packets from a network behind a different router.
  if (only && (!target || (ingress && only.type !== "local"))) return only.id;
  if (!target) return "";
  const candidates = (bindings.length ? bound : segments).filter(s =>
    s.networks.some(network => {
      const range = ipRange(network);
      return range && contains(range, target);
    }));
  return single(candidates)?.id ?? "";
}

function portFor(values: string[], filter: string, query?: PortRange) {
  const selected = portRanges(filter);
  const input = single(selected);
  if (input && input.start === input.end && matchesPort(values, input)) return String(input.start);
  if (query && query.start === query.end && matchesPort(values, query) &&
      (!selected.length || selected.some(r => r.start <= query.start && r.end >= query.end))) return String(query.start);
  const only = values.length === 1 ? single(portRanges(values[0])) : undefined;
  return only && only.start === only.end ? String(only.start) : "";
}

export function pathForRule(rule: Policy, filters: RuleFilters, segments: PathSegment[]): RulePath {
  const notes: string[] = [];
  const hints: RulePath["hints"] = {};
  const { src, dst } = rule;
  const services = rule.service_negate ? [] : matchingServices(rule, filters);
  const src_ports = [...new Set(services.flatMap(s => s.src_ports))];
  const dst_ports = [...new Set(services.flatMap(s => s.dst_ports))];
  if (rule.service_negate) notes.push("除外サービスです。確認する通信条件を指定してください。");
  const searchedIp = ipRange(filters.query);
  const searchedPort = /^\d/.test(filters.query.trim()) ? single(portRanges(filters.query)) : undefined;
  // A general search that matches both sides doesn't establish a direction.
  const bothIps = searchedIp?.host && matchesAddress(src, searchedIp, rule.src_negate) &&
    matchesAddress(dst, searchedIp, rule.dst_negate);
  const bothPorts = searchedPort && matchesPort(src_ports, searchedPort) && matchesPort(dst_ports, searchedPort);
  const ipQuery = bothIps ? undefined : searchedIp;
  const portQuery = bothPorts ? undefined : searchedPort;
  const source = endpoint(src, rule.src_negate, filters.source, ipQuery);
  const destination = endpoint(dst, rule.dst_negate, filters.destination, ipQuery);
  const nat = rule.interface ? undefined : rule.nat_usage;
  const sourceId = segmentFor(segments.filter(s => !s.destinationOnly), nat?.inside ?? rule.src_segments, source, true);
  const destinationId = segmentFor(segments, nat?.outside ?? rule.dst_segments, destination);
  if (nat) notes.push("NAT対象を選ぶACLです。転送可否はインターフェースのACLで判定します。");
  const protocols = [...new Set(services.map(s => s.protocol.toLowerCase()))];
  const proto = filters.protocol.toLowerCase() || single(protocols) || "";
  const protocol = proto === "icmpv6" ? "icmp" : [...portProtocols, "icmp"].includes(proto) ? proto : "";
  const families = new Set([source?.family, destination?.family].filter(f => f !== undefined));
  if (!families.size) {
    for (const s of segments) {
      if (s.id !== sourceId && s.id !== destinationId) continue;
      for (const network of s.networks) {
        const range = ipRange(network);
        if (range) families.add(range.family);
      }
    }
  }
  const family = rule.ip_version ?? (proto === "icmpv6" ? 6 : proto === "icmp" ? 4 : single([...families]));
  const sourcePort = portFor(src_ports, filters.sourcePort, portQuery);
  const port = portFor(dst_ports, filters.port, portQuery);
  const states = rule.states ?? [];
  const state = !states.length ? "new" : states.length === 1 && pathStates.includes(states[0]) ? states[0] : "";

  if (rule.enabled === false) notes.push("無効なルールです。");
  if (rule.confidence === "PARTIAL" || rule.confidence === "UNKNOWN" || rule.unsupported_matches?.length) notes.push("未確定の条件があります。");
  if (!protocol) hints.protocol = `プロトコルを選択（${rule.protocol.join(", ")}）`;
  if (!state) hints.state = `状態を選択（${states.join(", ")}）`;
  if (!family) hints.ipVersion = "IP familyを選択";
  if (!sourceId) hints.src = "入口セグメントを選択";
  if (!destinationId) hints.dst = "宛先セグメントを選択";
  for (const [field, name, range, values, negate] of [
    ["sourceIp", "送信元", source, src, rule.src_negate],
    ["destinationIp", "宛先", destination, dst, rule.dst_negate],
  ] as const) {
    if (!range?.host && (negate || !values.every(isAny))) {
      hints[field] = `${name}IP（${negate ? "除外 " : ""}${values.join(", ")}）を省略するとセグメント全体を評価します。`;
    }
  }
  if (!sourcePort && src_ports.some(v => !isAny(v))) hints.sourcePort = `送信元ポートを指定（${src_ports.join(", ")}）`;
  if (!port && dst_ports.some(v => !isAny(v))) hints.port = `宛先ポートを指定（${dst_ports.join(", ")}）`;
  return {
    label: `${rule.device} · ${rule.name} #${rule.sequence} · ${rule.action}`,
    conditions: {
      src: sourceId, dst: destinationId, sourceIp: source?.host ?? "", destinationIp: destination?.host ?? "",
      protocol, ipVersion: family ? String(family) : "", sourcePort, port, state,
      icmpType: rule.icmp_type == null ? "" : String(rule.icmp_type), assumeSession: false,
    },
    notes, hints,
  };
}
