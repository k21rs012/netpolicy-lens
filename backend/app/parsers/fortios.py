from __future__ import annotations

import ipaddress
import re

from ..models import (
    AddressObject, CanonicalConfig, Confidence, Device, Interface, NATRule, ParserCapabilities,
    ParserWarning, Policy, Route, Segment, ServiceObject, VLAN, Zone,
)
from ..policy_utils import service_fields
from .services import resolve_services, service
from .base import BaseConfigParser
from .common import interface_networks, mask_to_prefix, slug
from .registry import ParserRegistry
from .fortios_blocks import Block, parse_blocks
from .fortios_nat import FortiOSNAT


def _network(ip: str, mask: str) -> str:
    try:
        return str(ipaddress.ip_network(f"{ip}/{mask}", strict=False))
    except ValueError:
        return ip


@ParserRegistry.register
class FortiOSParser(BaseConfigParser):
    parser_id = "fortinet_fortios"
    capabilities = ParserCapabilities(
        parser_id=parser_id, label="Fortinet FortiOS", interfaces=True, vlans=True,
        zones=True, routes=True, acl=True, firewall_policy=True, nat=True,
        address_objects=True, service_objects=True, ipv6=True,
    )

    @classmethod
    def detect(cls, config: str) -> float:
        score = 0.0
        score += 0.28 if re.search(r"(?m)^config system interface\s*$", config) else 0
        score += 0.28 if re.search(r"(?m)^config firewall policy\s*$", config) else 0
        score += 0.18 if re.search(r"(?m)^config firewall address\s*$", config) else 0
        score += 0.16 if re.search(r"(?m)^\s*set (?:srcintf|dstintf|srcaddr|dstaddr) ", config) else 0
        score += 0.10 if re.search(r"(?m)^\s*set hostname ", config) else 0
        return min(score, 1.0)

    def _block_trace(self, block: Block):
        return self.trace(block.line_start, "\n".join(block.raw_lines) or block.raw_start,
                          block.line_end or block.line_start)

    def parse(self) -> CanonicalConfig:
        blocks, unsupported = parse_blocks(self.lines, self.parser_id)
        vdoms = {b.name for b in blocks if b.section == "vdom"}
        vdoms.update(v for b in blocks if b.section == "system interface" for v in b.values.get("vdom", []))
        if len(vdoms) > 1:
            raise ValueError("複数VDOMの一括解析には未対応です。VDOMごとに設定ファイルを分けてください。")
        global_block = next((b for b in blocks if b.section == "system global" and "hostname" in b.values), None)
        hostname = global_block.values["hostname"][0] if global_block else slug(self.source_file.rsplit(".", 1)[0])
        device_id = slug(hostname)
        device = Device(id=device_id, hostname=hostname, vendor="fortinet", network_os="fortios",
                        platform="FortiGate", source_file=self.source_file)
        device.features["dynamic_routing"] = any(block.section in {"router ospf", "router ospf6", "router bgp", "router rip"} for block in blocks)
        for warning in unsupported: warning.device = device_id
        warnings: list[ParserWarning] = []

        interfaces: list[Interface] = []
        vlans: list[VLAN] = []
        iface_by_name: dict[str, Interface] = {}
        for block in [b for b in blocks if b.section == "system interface"]:
            values = block.values
            iface = Interface(device=device_id, name=block.name, disabled=values.get("status") == ["down"],
                description=(values.get("description") or values.get("alias") or [None])[0],
                vrf=(values.get("vrf") or [None])[0],
                trace=self._block_trace(block))
            if len(values.get("ip", [])) >= 2:
                iface.addresses.append(f"{values['ip'][0]}/{mask_to_prefix(values['ip'][1])}")
            iface.addresses.extend(values.get("ip6-address", []))
            if values.get("vlanid"):
                iface.vlan_id = int(values["vlanid"][0])
                vlan = VLAN(device=device_id, id=iface.vlan_id, name=block.name,
                    subnets=interface_networks(iface.addresses),
                    gateway=iface.addresses[0].split("/")[0] if iface.addresses else None,
                    trace=self._block_trace(block))
                vlans.append(vlan)
            interfaces.append(iface); iface_by_name[iface.name] = iface

        address_objects: list[AddressObject] = []
        address_values: dict[str, list[str]] = {"all": ["any"], "any": ["any"]}
        for block in [b for b in blocks if b.section in ("firewall address", "firewall address6")]:
            values: list[str] = []
            if len(block.values.get("subnet", [])) >= 2:
                values.append(_network(block.values["subnet"][0], block.values["subnet"][1]))
            values.extend(block.values.get("ip6", []))
            if block.values.get("start-ip") and block.values.get("end-ip"):
                values.append(f"{block.values['start-ip'][0]}-{block.values['end-ip'][0]}")
            if block.values.get("fqdn"): values.extend(block.values["fqdn"])
            address_values[block.name] = values or ["unknown"]
            address_objects.append(AddressObject(device=device_id, name=block.name, values=address_values[block.name]))
        group_members = {b.name: b.values.get("member", []) for b in blocks if b.section in ("firewall addrgrp", "firewall addrgrp6")}

        exclusions = {b.name: b.values.get("exclude-member", []) for b in blocks
                      if b.section in ("firewall addrgrp", "firewall addrgrp6")
                      and b.values.get("exclude") == ["enable"]}

        def subtract(values: list[str], excluded: list[str]) -> list[str]:
            try:
                nets = [ipaddress.ip_network(v, strict=False) for v in values]
                for value in excluded:
                    cut = ipaddress.ip_network(value, strict=False)
                    remaining = []
                    for net in nets:
                        if net.version != cut.version or not net.overlaps(cut):
                            remaining.append(net)
                        elif cut.subnet_of(net):
                            remaining.extend(net.address_exclude(cut))
                    nets = remaining
                return [str(net) for net in nets]
            except ValueError:
                return ["unknown"]

        def resolve_addresses(names: list[str], seen: set[str] | None = None) -> list[str]:
            seen = seen or set(); result: list[str] = []
            for name in names or ["all"]:
                if name in seen:
                    result.append("unknown")
                elif name in group_members:
                    values = resolve_addresses(group_members[name], seen | {name}) if group_members[name] else []
                    if name in exclusions:
                        values = (subtract(values, resolve_addresses(exclusions[name], seen | {name}))
                                  if exclusions[name] else ["unknown"])
                    result.extend(values)
                else: result.extend(address_values.get(name, [name]))
            return list(dict.fromkeys(result))

        service_objects: list[ServiceObject] = []
        service_values = {name: [service(proto, port)] for name, proto, port in (
            ("ALL", "any", "any"), ("HTTPS", "tcp", "443"), ("HTTP", "tcp", "80"),
            ("SSH", "tcp", "22"), ("DNS", "udp", "53"), ("PING", "icmp", "any"), ("NTP", "udp", "123"))}
        for block in [b for b in blocks if b.section == "firewall service custom"]:
            terms = []
            for proto in ("tcp", "udp", "sctp"):
                for entry in block.values.get(proto + "-portrange", []):
                    dst, _, src = entry.partition(":")
                    terms.append(service(proto, dst, src or "any"))
            if (block.values.get("protocol") or [""])[0].upper() in ("ICMP", "ICMP6"):
                terms.append(service("icmp"))
            service_values[block.name] = terms
            for term in terms:
                service_objects.append(ServiceObject(device=device_id, name=block.name,
                    protocol=term.protocol, ports=term.dst_ports))
        service_groups = {b.name: b.values.get("member", []) for b in blocks if b.section == "firewall service group"}

        zones: list[Zone] = []
        zone_members: dict[str, list[str]] = {}
        for block in [b for b in blocks if b.section == "system zone"]:
            members = block.values.get("interface", []); zone_members[block.name] = members
            zones.append(Zone(device=device_id, name=block.name, interfaces=members,
                segment_id=f"{device_id}-zone-{slug(block.name)}", trace=self._block_trace(block)))
            for member in members:
                if member in iface_by_name: iface_by_name[member].zone = block.name

        segments: list[Segment] = []
        for zone in zones:
            networks = [net for name in zone.interfaces if name in iface_by_name for net in interface_networks(iface_by_name[name].addresses)]
            segments.append(Segment(id=zone.segment_id, name=zone.name.upper(), type="zone", device=device_id, networks=networks,
                vrf=next((iface_by_name[name].vrf for name in zone.interfaces if name in iface_by_name and iface_by_name[name].vrf), None)))
            for name in zone.interfaces:
                if name in iface_by_name: iface_by_name[name].segment_id = zone.segment_id
        for iface in interfaces:
            if not iface.segment_id:
                iface.segment_id = f"{device_id}-if-{slug(iface.name)}"
                segments.append(Segment(id=iface.segment_id, name=iface.name.upper(), type="vlan" if iface.vlan_id else "interface",
                    device=device_id, vlan_id=iface.vlan_id, networks=interface_networks(iface.addresses), vrf=iface.vrf))

        segment_by_name = {s.name.lower(): s.id for s in segments}
        segment_by_name.update({i.name.lower(): i.segment_id for i in interfaces if i.segment_id})
        segment_by_name.update({z.name.lower(): z.segment_id for z in zones})

        policies: list[Policy] = []
        nat_parser = FortiOSNAT(self, blocks, device_id, address_objects, resolve_addresses)
        device.features["central_nat"] = nat_parser.central
        nat_rules = nat_parser.vip_rules()
        for rule in nat_rules:
            address_values[rule.name] = [rule.translated_dst or "unknown"]
            # A routed public VIP need not belong to an interface subnet.
            # Expose an endpoint so Path can select its pre-NAT address.
            try:
                public = ipaddress.ip_network(rule.original_dst)
            except ValueError:
                continue
            interface = iface_by_name.get(rule.in_interfaces[0]) if rule.in_interfaces else None
            vrf = interface.vrf if interface else None
            covered = any(s.vrf == vrf and any(public.version == ipaddress.ip_network(n).version
                          and public.subnet_of(ipaddress.ip_network(n)) for n in s.networks) for s in segments)
            if not rule.disabled and public.num_addresses == 1 and not covered:
                segments.append(Segment(id=f"{device_id}-vip-{slug(rule.name)}", name=f"VIP · {rule.name}",
                                        type="logical", device=device_id, networks=[str(public)], vrf=vrf))
        group_members.update(nat_parser.vip_groups)


        def unknown_addresses(names: list[str], seen: set[str] | None = None) -> set[str]:
            seen = seen or set(); result: set[str] = set()
            for name in names:
                if name in seen or name in address_values: continue
                if name in group_members:
                    result.update(unknown_addresses(group_members[name], seen | {name})); continue
                try:
                    ipaddress.ip_network(name, strict=False)
                except ValueError:
                    result.add(name)
            return result

        policy_blocks = [b for b in blocks if b.section == "firewall policy"]
        policy_order = [block.name for block in policy_blocks]
        section = ""
        for raw in self.lines:
            line = raw.strip()
            if line == "config firewall policy": section = "firewall policy"; continue
            if line == "end" and section: section = ""; continue
            if section != "firewall policy": continue
            if match := re.match(r"move\s+(\S+)\s+(before|after)\s+(\S+)", line):
                item, where, anchor = match.groups()
                if item in policy_order and anchor in policy_order and item != anchor:
                    policy_order.remove(item); index = policy_order.index(anchor)
                    policy_order.insert(index + (1 if where == "after" else 0), item)
        by_policy_id = {block.name: block for block in policy_blocks}
        ordered_policy_blocks = [by_policy_id[name] for name in policy_order]
        for order, block in enumerate(ordered_policy_blocks, 1):
            if (block.values.get("status") or ["enable"])[0] == "disable":
                continue
            source_names = block.values.get("srcintf", []); destination_names = block.values.get("dstintf", [])
            terms = resolve_services(block.values.get("service") or ["ALL"], service_values, service_groups)
            action = (block.values.get("action") or ["deny"])[0]
            canonical_action = "permit" if action in ("accept", "allow") else "deny" if action == "deny" else "unknown"
            ipv6_only = ("srcaddr6" in block.values or "dstaddr6" in block.values) and not (
                "srcaddr" in block.values or "dstaddr" in block.values)
            supported_fields = {"name", "status", "service-negate", "srcintf", "dstintf", "srcaddr", "dstaddr", "service",
                                "action", "nat", "comments", "logtraffic", "schedule", "srcaddr-negate", "dstaddr-negate",
                                "uuid", "fixedport", "port-preserve", "ippool", "poolname", "match-vip"}
            if ipv6_only:
                supported_fields.update({"srcaddr6", "dstaddr6"})
            partial = bool(set(block.values) - supported_fields)
            if block.values.get("schedule") and block.values["schedule"][0].lower() != "always": partial = True
            policy = Policy(id=f"{device_id}:policy:{block.name}", device=device_id,
                name=(block.values.get("name") or [f"policy-{block.name}"])[0],
                sequence=int(block.name) if block.name.isdigit() else order, order=order,
                ip_version=6 if ipv6_only else 4 if not {"srcaddr6", "dstaddr6"}.intersection(block.values) else None,
                src=resolve_addresses(block.values.get("srcaddr6" if ipv6_only else "srcaddr", [])),
                dst=resolve_addresses(block.values.get("dstaddr6" if ipv6_only else "dstaddr", [])),
                src_negate=(block.values.get("srcaddr-negate") or ["disable"])[0] == "enable",
                dst_negate=(block.values.get("dstaddr-negate") or ["disable"])[0] == "enable",
                src_segments=[segment_by_name[x.lower()] for x in source_names if x.lower() in segment_by_name],
                dst_segments=[segment_by_name[x.lower()] for x in destination_names if x.lower() in segment_by_name],
                **service_fields(terms), service_negate=block.values.get("service-negate") == ["enable"],
                action=canonical_action, direction="zone",
                chain_id="fortios:policy",
                confidence=Confidence.PARTIAL if partial else Confidence.EXACT,
                from_zone=None if "any" in source_names else ", ".join(source_names) or None,
                to_zone=None if "any" in destination_names else ", ".join(destination_names) or None,
                trace=self._block_trace(block))
            vip_names, ordinary = nat_parser.policy_destinations(block.values.get("dstaddr", []))
            policy.destination_vips = vip_names
            policy.vip_only = bool(vip_names) and not ordinary
            policy.match_vip = ({"enable": True, "disable": False}.get((block.values.get("match-vip") or [""])[0]))
            if vip_names and (ordinary or policy.dst_negate or nat_parser.central):
                policy.unsupported_matches.append("FortiOS VIP mixed/negated/central policy reference")
            policies.append(policy)
            unresolved = unknown_addresses([*block.values.get("srcaddr", []), *block.values.get("dstaddr", [])])
            unresolved.update(x for x in [*source_names, *destination_names] if x.lower() not in segment_by_name and x.lower() != "any")
            unresolved.update(t.unresolved for t in terms if t.unresolved)
            for reference in sorted(unresolved):
                warnings.append(ParserWarning(device=device_id, line=block.line_start,
                    config="\n".join(block.raw_lines), reason=f"unresolved policy reference: {reference}", parser=self.parser_id))
            if not nat_parser.central and (block.values.get("nat") or ["disable"])[0] == "enable":
                nat_rules.append(nat_parser.policy_snat(block, policy, order))
        nat_rules.extend(nat_parser.central_rules())
        nat_parser.finalize_vips(nat_rules, policies)
        for rule in nat_rules:
            for reason in rule.unsupported_matches:
                warnings.append(ParserWarning(device=device_id, line=rule.trace.line_start if rule.trace else 1,
                    config=rule.trace.raw_config if rule.trace else rule.name, reason=reason, parser=self.parser_id))

        routes: list[Route] = []
        for block in [b for b in blocks if b.section in ("router static", "router static6")]:
            if block.values.get("status") == ["disable"]:
                continue
            default = "::/0" if block.section == "router static6" else "0.0.0.0/0"
            destination = block.values.get("dst") or block.values.get("dst6") or [default]
            dest = _network(destination[0], destination[1]) if len(destination) >= 2 else destination[0]
            routes.append(Route(device=device_id, destination=dest,
                route_type="blackhole" if block.values.get("blackhole") == ["enable"] else "unicast",
                next_hop=(block.values.get("gateway") or block.values.get("gateway6") or [None])[0],
                interface=(block.values.get("device") or [None])[0],
                vrf=(block.values.get("vrf") or [None])[0],
                metric=int(block.values["distance"][0]) if block.values.get("distance") and block.values["distance"][0].isdigit() else None,
                trace=self._block_trace(block)))
        for nat_rule in nat_rules:
            nat_rule.semantics_version = 1
        return CanonicalConfig(device=device, interfaces=interfaces, vlans=vlans, segments=segments, zones=zones,
            routes=routes, policies=policies, nat=nat_rules, address_objects=address_objects,
            service_objects=service_objects, warnings=warnings, unsupported=unsupported)
