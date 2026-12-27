from __future__ import annotations

import re

from ..models import CanonicalConfig, Confidence, Device, Interface, ParserCapabilities, ParserWarning, Policy, Route, Segment, VLAN
from .base import BaseConfigParser
from .common import hostname_from, interface_networks, slug
from .registry import ParserRegistry
from .yamaha_nat import parse_nat


@ParserRegistry.register
class YamahaRTXParser(BaseConfigParser):
    parser_id = "yamaha_rtx"
    capabilities = ParserCapabilities(parser_id="yamaha_rtx", label="Yamaha RTX", interfaces=True, vlans=True, routes=True, acl=True, firewall_policy=True, nat=True, ipv6=True)

    @classmethod
    def detect(cls, config: str) -> float:
        score = 0.0
        score += 0.38 if re.search(r"(?m)^ip (?:lan|vlan)\S* address ", config) else 0
        score += 0.32 if re.search(r"(?m)^(?:ip|ipv6) filter \d+ ", config) else 0
        score += 0.2 if re.search(r"(?m)^(?:ip|ipv6) \S+ secure filter (?:in|out)", config) else 0
        score += 0.1 if re.search(r"(?m)^(?:ip|ipv6) route default gateway", config) else 0
        return min(score, 1.0)

    def parse(self) -> CanonicalConfig:
        hostname = hostname_from(self.config, self.source_file); device_id = slug(hostname)
        device = Device(id=device_id, hostname=hostname, vendor="yamaha", network_os="rtx", source_file=self.source_file)
        device.features["dynamic_routing"] = bool(re.search(r"(?m)^(?:ospf|bgp|rip) (?:use|router-id|autonomous-system)\b", self.config))
        ifaces: dict[str, Interface] = {}; vlans: list[VLAN] = []; policies: list[Policy] = []; routes: list[Route] = []; bindings: list[tuple[str, str, list[str], int, int]] = []
        vlan_ifaces: dict[int, str] = {}
        unsupported: list[ParserWarning] = []
        selected = {"pp": None, "tunnel": None}
        for n, raw in enumerate(self.lines, 1):
            line = raw.strip()
            if selection := re.fullmatch(r"(pp|tunnel) select (\S+)", line):
                selected[selection[1]] = selection[2]
                continue
            # Keep numbered PP/tunnel contexts separate for NAT and filters.
            if scoped := re.match(r"(ip|ipv6) (pp|tunnel) (.+)", line):
                kind = scoped[2]
                name = kind + (selected[kind] or "-unselected")
                ifaces.setdefault(name, Interface(device=device_id, name=name))
                line = f"{scoped[1]} {name} {scoped[3]}"
            if route := re.fullmatch(r"(ip|ipv6) route (\S+) gateway (pp|tunnel) (\d+)", line):
                name = route[3] + route[4]
                ifaces.setdefault(name, Interface(device=device_id, name=name))
                destination = ("::/0" if route[1] == "ipv6" else "0.0.0.0/0") if route[2] == "default" else route[2]
                routes.append(Route(device=device_id, destination=destination, interface=name, trace=self.trace(n, raw)))
                continue
            family = 6 if line.startswith("ipv6 ") else 4
            if match := re.match(r"ip (\S+) address (\S+)", line):
                iface = ifaces.setdefault(match.group(1), Interface(device=device_id, name=match.group(1), trace=self.trace(n, raw))); iface.addresses.append(match.group(2))
            elif match := re.match(r"ipv6 (\S+) address (\S+)", line):
                iface = ifaces.setdefault(match.group(1), Interface(device=device_id, name=match.group(1), trace=self.trace(n, raw))); iface.addresses.append(match.group(2))
            elif match := re.match(r"vlan (\S+) 802\.1q vid=(\d+)(?: name=(\S+))?", line):
                vlan_id = int(match.group(2)); vlan_ifaces[vlan_id] = match.group(1)
                vlans.append(VLAN(device=device_id, id=vlan_id, name=match.group(3) or f"VLAN{match.group(2)}", trace=self.trace(n, raw)))
            elif match := re.match(
                r"(?:ip|ipv6) filter (\d+) (pass|reject|restrict)(?:-log|-nolog)?"
                r"(?: (\S+))?(?: (\S+))?(?: (\S+))?(?: (\S+))?(?: (\S+))?$",
                line,
            ):
                action = {"pass": "permit", "reject": "reject", "restrict": "restrict"}[match.group(2)]
                src, dst, protocol, src_port, dst_port = (match.group(index) or "*" for index in range(3, 8))
                policies.append(Policy(id=f"{device_id}:filter{'6' if family == 6 else ''}:{match.group(1)}", device=device_id, ip_version=family,
                    name=f"filter-{match.group(1)}", sequence=int(match.group(1)), src=src.split(","), dst=dst.split(","),
                    protocol=protocol.split(","), src_ports=src_port.split(","), dst_ports=dst_port.split(","),
                    action=action, trace=self.trace(n, raw)))
            elif match := re.match(r"(?:ip|ipv6) filter dynamic (\d+) (\S+) (\S+) (\S+)(?: (\S+))?", line):
                service = match.group(4).lower()
                services = {"ftp": ("tcp", "21"), "www": ("tcp", "80"), "http": ("tcp", "80"),
                            "https": ("tcp", "443"), "domain": ("udp", "53"), "dns": ("udp", "53"),
                            "smtp": ("tcp", "25"), "pop3": ("tcp", "110"), "ntp": ("udp", "123")}
                supported = service in services or service in {"tcp", "udp", "icmp"}
                protocol, dst_port = services.get(service, (service if supported else "ip", "any"))
                policies.append(Policy(id=f"{device_id}:dynamic{'6' if family == 6 else ''}:{match.group(1)}", device=device_id, ip_version=family,
                    name=f"dynamic-{match.group(1)}", sequence=int(match.group(1)), src=match.group(2).split(","),
                    dst=match.group(3).split(","), protocol=[protocol], dst_ports=[dst_port], action="permit",
                    confidence=Confidence.EXACT if supported else Confidence.PARTIAL,
                    unsupported_matches=[] if supported else [service],
                    states=["new", "established", "related"], trace=self.trace(n, raw)))
            elif match := re.match(r"(?:ip|ipv6) (\S+) secure filter (in|out) (.+)", line):
                tokens = match.group(3).split()
                split = tokens.index("dynamic") if "dynamic" in tokens else len(tokens)
                dynamic = tokens[split + 1:]
                bindings.append((match.group(1), match.group(2), dynamic + tokens[:split], len(dynamic), family))
            elif match := re.match(r"(ip|ipv6) route (\S+) gateway (\S+)(?: (\S+))?", line):
                default = "::/0" if match.group(1) == "ipv6" else "0.0.0.0/0"
                discard = match[3].lower() == "null" and match[4] is None
                routes.append(Route(device=device_id, destination=default if match[2] == "default" else match[2],
                    next_hop=None if discard else match[3], interface=match[4],
                    route_type="blackhole" if discard else "unicast", trace=self.trace(n, raw)))
            elif line.startswith("nat descriptor ") or re.match(r"ip \S+ nat descriptor ", line):
                continue  # Parsed together with descriptor bindings below.
            elif line.startswith(("ip filter ", "ipv6 filter ", "nat descriptor ")):
                unsupported.append(ParserWarning(device=device_id, line=n, config=line,
                    reason="unsupported security statement", parser=self.parser_id))
        segments: list[Segment] = []
        for iface in ifaces.values():
            vlan = next((item for item in vlans if vlan_ifaces.get(item.id) == iface.name), None)
            if vlan:
                iface.vlan_id = vlan.id; vlan.subnets = interface_networks(iface.addresses)
                vlan.gateway = iface.addresses[0].split("/")[0] if iface.addresses else None
            iface.segment_id = f"{device_id}-{slug(iface.name)}"; segments.append(Segment(id=iface.segment_id, name=vlan.name if vlan else iface.name.upper(), type="vlan" if vlan else "interface", device=device_id, vlan_id=vlan.id if vlan else None, networks=interface_networks(iface.addresses)))
        static_map = {(p.ip_version, str(p.sequence)): p for p in policies if p.name.startswith("filter-")}
        dynamic_map = {(p.ip_version, str(p.sequence)): p for p in policies if p.name.startswith("dynamic-")}
        bind_counts: dict[tuple[int, str, str], int] = {}
        for _, _, ids, dynamic_count, family in bindings:
            for order, pid in enumerate(ids):
                key = (family, "dynamic" if order < dynamic_count else "static", pid)
                bind_counts[key] = bind_counts.get(key, 0) + 1
        bound_items: list[Policy] = []; bound_keys: set[tuple[int, str, str]] = set()
        for iface_name, direction, ids, dynamic_count, family in bindings:
            iface = ifaces.setdefault(iface_name, Interface(device=device_id, name=iface_name))
            target = iface.acl_in if direction == "in" else iface.acl_out; target.extend(ids)
            for order, pid in enumerate(ids):
                policy = dynamic_map.get((family, pid)) if order < dynamic_count else static_map.get((family, pid))
                if policy:
                    item = policy.model_copy(deep=True); key = (family, "dynamic" if order < dynamic_count else "static", pid)
                    item.interface = iface_name; item.direction = direction
                    item.chain_id = f"{direction}:{iface_name}:secure-filter{'6' if family == 6 else ''}"; item.order = order
                    if bind_counts[key] > 1: item.id = f"{policy.id}:{direction}:{iface_name}"
                    if iface.segment_id and direction == "in": item.src_segments = [iface.segment_id]
                    if iface.segment_id and direction == "out": item.dst_segments = [iface.segment_id]
                    bound_items.append(item); bound_keys.add(key)
        policies = [policy for policy in policies if (policy.ip_version, ("dynamic" if policy.name.startswith("dynamic-") else "static"), str(policy.sequence)) not in bound_keys]
        policies.extend(bound_items)
        nat_rules, nat_warnings = parse_nat(self, device_id, ifaces)
        unsupported.extend(nat_warnings)
        return CanonicalConfig(device=device, interfaces=list(ifaces.values()), vlans=vlans, segments=segments,
            routes=routes, policies=policies, nat=nat_rules, unsupported=unsupported)
