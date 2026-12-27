import ipaddr from "ipaddr.js";
import type { Policy } from "./types";

export type IpRange = { family: 4 | 6; start: bigint; end: bigint; host?: string };
export type PortRange = { start: number; end: number };

export function isAny(value: string) {
  return ["any", "all", "*"].includes(value.toLowerCase());
}

function address(value: string) {
  // ipaddr also accepts short and integer IPv4 forms. A number in the search box is a port.
  if (value.includes(":") ? value.includes("%") || !ipaddr.IPv6.isValid(value)
    : !ipaddr.IPv4.isValidFourPartDecimal(value)) return;
  const ip = ipaddr.parse(value);
  const bytes = ip.toByteArray();
  const number = bytes.reduce((acc, byte) => acc * 256n + BigInt(byte), 0n);
  const family = ip.kind() === "ipv4" ? 4 : 6;
  return { family, number, bits: bytes.length * 8, text: ip.toString() } as const;
}

export function ipRange(raw: string): IpRange | undefined {
  const value = raw.trim().replace(/^host\s+/i, "");
  if (!/[.:]/.test(value)) return;
  const [first, last, extra] = value.split(/\s*-\s*/);
  const [literal, prefix, tail] = first.split("/");
  const ip = address(literal);
  if (!ip || tail !== undefined || extra !== undefined) return;
  if (last !== undefined) {
    const end = address(last);
    if (prefix !== undefined || !end || end.family !== ip.family || end.number < ip.number) return;
    return { family: ip.family, start: ip.number, end: end.number };
  }
  if (prefix !== undefined && (!/^\d{1,3}$/.test(prefix) || Number(prefix) > ip.bits)) return;
  const shift = BigInt(ip.bits - Number(prefix ?? ip.bits));
  const start = (ip.number >> shift) << shift;
  return { family: ip.family, start, end: start + (1n << shift) - 1n, host: shift ? undefined : ip.text };
}

export function contains(outer: IpRange, inner: IpRange) {
  return outer.family === inner.family && outer.start <= inner.start && outer.end >= inner.end;
}

const services = new Map<string, number>([
  ["ftp-data", 20], ["ftp", 21], ["ssh", 22], ["telnet", 23], ["smtp", 25], ["domain", 53],
  ["dns", 53], ["bootps", 67], ["bootpc", 68], ["tftp", 69], ["http", 80], ["www", 80],
  ["pop3", 110], ["ntp", 123], ["imap", 143], ["snmp", 161], ["snmptrap", 162],
  ["bgp", 179], ["https", 443], ["syslog", 514],
]);

// Port values are normalized by the parsers, including IOS "range 80-90" and "eq 443".
export function portRanges(raw: string): PortRange[] {
  const value = raw.trim().toLowerCase().replace(/^eq\s+/, "");
  const service = services.get(value);
  if (service !== undefined) return [{ start: service, end: service }];
  const match = /^(?:(lt|gt|neq|range)\s+)?(\d{1,5})(?:(?:\s*-\s*|\s+)(\d{1,5}))?$/.exec(value);
  if (!match) return [];
  const [, op, from, to] = match;
  const start = Number(from), end = Number(to ?? from);
  if (start > end || end > 65535 || (op === "range" && !to) || (op && op !== "range" && to)) return [];
  if (!op || op === "range") return [{ start, end }];
  const ranges: PortRange[] = [];
  if (op !== "gt" && start > 0) ranges.push({ start: 0, end: start - 1 });
  if (op !== "lt" && start < 65535) ranges.push({ start: start + 1, end: 65535 });
  return ranges;
}

export function matchesAddress(values: string[], ip: IpRange, negate?: boolean) {
  if (negate) return false;
  return values.some(value => {
    const range = ipRange(value);
    return range && range.family === ip.family && range.start <= ip.end && range.end >= ip.start;
  });
}

export function matchesPort(values: string[], port: PortRange) {
  return values.some(value => portRanges(value).some(range => range.start <= port.end && range.end >= port.start));
}

export const emptyFilters = {
  query: "", device: "", vendor: "", networkOs: "", source: "", destination: "",
  action: "", protocol: "", sourcePort: "", port: "",
};
export type RuleFilters = typeof emptyFilters;

function endpointQuery(text: string) {
  const value = text.trim().toLowerCase();
  const ip = ipRange(value);
  return (values: string[], zone?: string, negate?: boolean) => {
    if (!value) return true;
    if (ip) return matchesAddress(values, ip, negate);
    if (isAny(value)) return values.some(isAny);
    return [zone, ...values].some(v => v?.toLowerCase().includes(value));
  };
}

function portQuery(text: string) {
  const value = text.trim().toLowerCase();
  const ports = portRanges(value);
  return (values: string[]) => !value || (ports.length
    ? ports.some(range => matchesPort(values, range))
    : values.some(v => v.toLowerCase() === value || (isAny(value) && isAny(v))));
}

function ruleQuery(text: string) {
  const query = text.trim().toLowerCase();
  const ip = ipRange(query);
  const ports = /^\d/.test(query) ? portRanges(query) : [];
  return (p: Policy) => {
    if (!query) return true;
    // Search explicit conditions. A wildcard on the opposite side must not match every IP or port.
    if (ip) return matchesAddress(p.src, ip, p.src_negate) || matchesAddress(p.dst, ip, p.dst_negate);
    if (ports.length) return p.name === query || ports.some(port =>
      matchesPort(p.src_ports ?? [], port) || matchesPort(p.dst_ports, port));
    if (/^#\d+$/.test(query)) return String(p.sequence) === query.slice(1);
    if (isAny(query)) return [p.src, p.dst, p.src_ports ?? ["any"], p.dst_ports].some(values => values.some(isAny));
    return [p.id, p.name, p.device, p.interface, p.nat_usage && "NAT", p.direction, p.from_zone, p.to_zone, p.action, p.jump_target,
      ...p.src, ...p.dst, ...p.protocol, ...(p.src_ports ?? []), ...p.dst_ports, ...(p.states ?? []),
      p.trace?.source_file, p.trace?.raw_config, ...(p.unsupported_matches ?? []),
    ].some(v => v?.toLowerCase().includes(query));
  };
}

export function matchingServices(rule: Policy, filters: RuleFilters) {
  const source = portQuery(filters.sourcePort);
  const destination = portQuery(filters.port);
  const services = rule.services?.length ? rule.services : rule.protocol.map(protocol => ({
    protocol, src_ports: rule.src_ports ?? ["any"], dst_ports: rule.dst_ports,
  }));
  return services.filter(s => (!filters.protocol || s.protocol === filters.protocol)
    && source(s.src_ports) && destination(s.dst_ports));
}

export function filterRules(items: Policy[], owners: Map<string, { vendor: string; network_os: string }>, filters: RuleFilters) {
  const query = ruleQuery(filters.query);
  const source = endpointQuery(filters.source);
  const destination = endpointQuery(filters.destination);
  return items.filter(p => {
    const owner = owners.get(p.device);
    return (!filters.device || p.device === filters.device) &&
      (!filters.vendor || owner?.vendor === filters.vendor) &&
      (!filters.networkOs || owner?.network_os === filters.networkOs) &&
      (!filters.action || p.action === filters.action) &&
      source(p.src, p.from_zone, p.src_negate) && destination(p.dst, p.to_zone, p.dst_negate) &&
      matchingServices(p, filters).length > 0 && query(p);
  });
}
