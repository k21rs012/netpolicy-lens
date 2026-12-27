from __future__ import annotations

import re

from ..models import CanonicalConfig, Device, Interface, NATRule, ParserCapabilities, ParserWarning, Policy, Route, Segment, VLAN
from .cisco_acl import bind_acls, check_sequences, parse_acl_rule
from .cisco_nat import parse_ios_nat
from .cisco_routing import parse_forwarding
from .base import BaseConfigParser
from .common import hostname_from, interface_networks, mask_to_prefix, slug
from .registry import ParserRegistry


# IOS 15.x configuration syntax also occurs on early IOS-XE. Only
# prefer XE when platform evidence or a newer release supports it.
_XE_SIGNAL = re.compile(
    r"(?mi)^(?:version (?:1[6-9]|[2-9]\d)(?:\.\d+)*\s*$|"
    r"(?:! )?Cisco IOS[- ]XE Software\b|boot system .*packages\.conf\b|"
    r"platform (?:qfp |hardware throughput )|license udi pid (?:ISR4|C8[23]00|C9[2356]00))"
)


class CiscoBaseParser(BaseConfigParser):
    capabilities = ParserCapabilities(
        parser_id="cisco_ios", label="Cisco IOS", interfaces=True, vlans=True, routes=True,
        acl=True, nat=True, ipv6=True,
    )
    network_os = "ios"

    @classmethod
    def detect(cls, config: str) -> float:
        score = 0.0
        score += 0.32 if re.search(r"(?m)^interface (?:Gigabit|Fast|TenGigabit|Vlan|Loopback)", config) else 0
        score += 0.2 if re.search(r"(?m)^ip nat inside source ", config) else 0
        score += 0.28 if re.search(r"(?m)^(?:ip access-list (?:standard|extended)|ipv6 access-list) ", config) else 0
        score += 0.2 if re.search(r"(?m)^version \d+(?:\.\d+)*\s*$", config) else 0
        score += 0.1 if re.search(r"(?m)^vlan \d+", config) else 0
        score += 0.1 if re.search(r"(?m)^hostname \S+", config) else 0
        return min(score, 1.0)

    def parse(self) -> CanonicalConfig:
        hostname = hostname_from(self.config, self.source_file)
        device = Device(id=slug(hostname), hostname=hostname, vendor="cisco", network_os=self.network_os,
                        platform=None, source_file=self.source_file)
        device.features["dynamic_routing"] = bool(re.search(r"(?m)^router (?:ospf|ospfv3|bgp|isis|rip|eigrp)\b", self.config))
        interfaces: list[Interface] = []
        vlans: list[VLAN] = []
        routes: list[Route] = []
        nat_rules: list[NATRule] = []
        nat_commands = []
        nat_roles = {"inside": set(), "outside": set()}
        ios = self.network_os in {"ios", "ios-xe"}
        policies: list[Policy] = []
        warnings: list[ParserWarning] = []
        unsupported: list[ParserWarning] = []
        current_if: Interface | None = None
        current_vlan: VLAN | None = None
        current_acl: str | None = None
        current_acl_standard = False
        current_acl_family = 4
        dhcp_interfaces: set[str] = set()
        acl_seq = 0
        for number, raw in enumerate(self.lines, 1):
            line = raw.strip()
            if not line or line.startswith("!"):
                continue
            if match := re.match(r"interface\s+(.+)", line):
                current_if = Interface(device=device.id, name=match.group(1), trace=self.trace(number, raw))
                interfaces.append(current_if); current_vlan = None; current_acl = None
                continue
            if match := re.match(r"vlan\s+(\d+)$", line):
                current_vlan = VLAN(device=device.id, id=int(match.group(1)), name=f"VLAN{match.group(1)}", trace=self.trace(number, raw))
                vlans.append(current_vlan); current_if = None; current_acl = None
                continue
            if match := re.match(r"ip access-list\s+(standard|extended)\s+(.+)", line):
                current_acl_family = 4
                current_acl = match.group(2); current_acl_standard = match.group(1) == "standard"
                current_if = None; current_vlan = None; acl_seq = 0
                continue
            if match := re.match(r"ipv6 access-list\s+(.+)", line):
                current_acl_family = 6
                current_acl = match.group(1); current_acl_standard = False; current_if = None; current_vlan = None; acl_seq = 0
                continue
            if not raw.startswith((" ", "\t")):
                current_if = None; current_vlan = None; current_acl = None
            if ios and re.match(r"ip\s+nat\s+", line):
                role = re.fullmatch(r"ip\s+nat\s+(inside|outside)", line)
                if current_if and role:
                    nat_roles[role[1]].add(current_if.name)
                else:
                    nat_commands.append(self.trace(number, raw))
                continue
            if current_if:
                if line in {"shutdown", "no shutdown"}:
                    current_if.disabled = line == "shutdown"
                elif match := re.match(r"description\s+(.+)", line): current_if.description = match.group(1)
                elif match := re.match(r"ip address\s+(\S+)(?:\s+(\S+))?", line):
                    if match.group(1) == "dhcp":
                        dhcp_interfaces.add(current_if.name)
                        warnings.append(ParserWarning(device=device.id, line=number, config=line,
                            reason="DHCPで取得するIPv4アドレスはconfigから未確定です", parser=self.parser_id))
                        continue
                    try:
                        address = match.group(1) if "/" in match.group(1) else f"{match.group(1)}/{mask_to_prefix(match.group(2) or '')}"
                        current_if.addresses.append(address)
                    except ValueError: warnings.append(ParserWarning(device=device.id, line=number, config=line, reason="invalid IPv4 address", parser=self.parser_id))
                elif match := re.match(r"ipv6 address\s+(\S+)", line): current_if.addresses.append(match.group(1))
                elif match := re.match(r"(?:ip )?vrf forwarding\s+(\S+)", line): current_if.vrf = match.group(1)
                elif match := re.match(r"ip policy route-map\s+(\S+)", line): current_if.policy_route_map = match.group(1)
                elif match := re.match(r"switchport access vlan\s+(\d+)", line): current_if.vlan_id = int(match.group(1))
                elif match := re.match(r"switchport trunk allowed vlan\s+(.+)", line):
                    current_if.trunk_vlans = [int(x) for x in re.findall(r"\d+", match.group(1))]
                elif match := re.match(r"(ip access-group|ipv6 traffic-filter)\s+(\S+)\s+(in|out)", line):
                    command, name, direction = match.groups()
                    family = 4 if command == "ip access-group" else 6
                    by_direction = current_if.acl_by_family.setdefault(family, {})
                    by_direction.setdefault(direction, []).append(name)
                    (current_if.acl_in if direction == "in" else current_if.acl_out).append(name)
                continue
            if current_vlan and (match := re.match(r"name\s+(.+)", line)):
                current_vlan.name = match.group(1); continue
            if current_acl and re.match(r"(?:\d+\s+)?(?:permit|deny)(?:\s+|$)", line):
                parsed = parse_acl_rule(self, device.id, current_acl, line, number, acl_seq, current_acl_standard)
                if parsed:
                    parsed.ip_version = current_acl_family
                    if current_acl_family == 6:
                        parsed.protocol = [{"icmp": "icmpv6", "ipv6": "ip"}.get(v, v) for v in parsed.protocol]
                    policies.append(parsed); acl_seq = parsed.sequence
                else: unsupported.append(ParserWarning(device=device.id, line=number, config=line, reason="unsupported ACL statement", parser=self.parser_id))
                continue
            if match := re.match(r"access-list\s+(\S+)\s+(.+)", line):
                acl_name = match.group(1)
                standard = acl_name.isdigit() and (1 <= int(acl_name) <= 99 or 1300 <= int(acl_name) <= 1999)
                parsed = parse_acl_rule(self, device.id, acl_name, match.group(2), number, len(policies), standard)
                if parsed:
                    parsed.ip_version = 4
                    parsed.trace = self.trace(number, raw)
                    policies.append(parsed)
                else: unsupported.append(ParserWarning(device=device.id, line=number, config=line, reason="unsupported ACL statement", parser=self.parser_id))
                continue
            if line.startswith(("ip route ", "ipv6 route ", "ip nat ")):
                entry = parse_forwarding(line, device.id, self.trace(number, raw))
                if isinstance(entry, Route):
                    routes.append(entry)
                    continue
                if isinstance(entry, NATRule):
                    nat_rules.append(entry)
                    continue
            if not current_acl and re.match(r"(?:\d+\s+)?(?:permit|deny)\s+", line):
                unsupported.append(ParserWarning(device=device.id, line=number, config=line,
                    reason="ACL名のないルールです。所属ACLを確認してください", parser=self.parser_id))
            if line.startswith(("ip nat ", "ipv6 access-list ", "access-list ")):
                unsupported.append(ParserWarning(device=device.id, line=number, config=line,
                    reason="unsupported security statement", parser=self.parser_id))

        check_sequences(policies, warnings, self.parser_id)

        segments: list[Segment] = []
        for vlan in vlans:
            svi = next((i for i in interfaces if i.name.lower() == f"vlan{vlan.id}"), None)
            if svi:
                vlan.subnets = interface_networks(svi.addresses)
                vlan.gateway = svi.addresses[0].split("/")[0] if svi.addresses else None
                svi.vlan_id = vlan.id
            seg_id = f"{device.id}-vlan-{vlan.id}"
            segments.append(Segment(id=seg_id, name=vlan.name, type="vlan", device=device.id, vlan_id=vlan.id, networks=vlan.subnets,
                                    vrf=svi.vrf if svi else None))
            for iface in interfaces:
                if iface.vlan_id == vlan.id: iface.segment_id = seg_id
        for iface in interfaces:
            if (iface.addresses or iface.name in dhcp_interfaces) and not iface.segment_id:
                iface.segment_id = f"{device.id}-{slug(iface.name)}"
                segments.append(Segment(id=iface.segment_id, name=(iface.description or iface.name) + (" · DHCP / IP未確定" if iface.name in dhcp_interfaces and not iface.addresses else ""), type="interface", device=device.id, networks=interface_networks(iface.addresses), vrf=iface.vrf))
        if ios and nat_commands:
            nat_rules = parse_ios_nat(device.id, self.parser_id, nat_commands, nat_roles, policies,
                                      interfaces, segments, warnings, unsupported)
        policies = bind_acls(policies, interfaces)
        return CanonicalConfig(device=device, interfaces=interfaces, vlans=vlans, segments=segments,
            routes=routes, policies=policies, nat=nat_rules, warnings=warnings, unsupported=unsupported)

@ParserRegistry.register
class CiscoIOSParser(CiscoBaseParser):
    parser_id = "cisco_ios"

    @classmethod
    def detect(cls, config: str) -> float:
        score = super().detect(config)
        if _XE_SIGNAL.search(config):
            score -= 0.08
        return max(score, 0.0)


@ParserRegistry.register
class CiscoIOSXEParser(CiscoBaseParser):
    parser_id = "cisco_iosxe"
    network_os = "ios-xe"
    capabilities = CiscoBaseParser.capabilities.model_copy(update={"parser_id": "cisco_iosxe", "label": "Cisco IOS-XE"})

    @classmethod
    def detect(cls, config: str) -> float:
        base = super().detect(config)
        if _XE_SIGNAL.search(config):
            base += 0.12
        elif re.search(r"(?m)^version 1[0-4](?:\.\d+)*\s*$", config):
            base -= 0.12
        elif re.search(r"(?m)^version 15(?:\.\d+)*\s*$", config):
            base -= 0.03
        return min(max(base, 0.0), 1.0)


@ParserRegistry.register
class CiscoNXOSParser(CiscoBaseParser):
    parser_id = "cisco_nxos"
    network_os = "nx-os"
    capabilities = CiscoBaseParser.capabilities.model_copy(
        update={"parser_id": "cisco_nxos", "label": "Cisco NX-OS"}
    )

    @classmethod
    def detect(cls, config: str) -> float:
        score = 0.0
        score += 0.55 if re.search(r"(?mi)^(?:!Command: show running-config|version .*NX-?OS|boot nxos)", config) else 0
        score += 0.2 if re.search(r"(?m)^feature (?:interface-vlan|nxapi|vpc|ospf)", config) else 0
        if re.search(r"(?m)^feature interface-vlan", config) and re.search(r"(?m)^ip access-list \S+\s*$", config):
            score += 0.4
        score += 0.15 if re.search(r"(?m)^interface Ethernet\d+/", config) else 0
        score += 0.1 if re.search(r"(?m)^hostname \S+", config) else 0
        return min(score, 1.0)

    def parse(self) -> CanonicalConfig:
        self.config = re.sub(
            r"(?m)^ip access-list (?!standard\s|extended\s)(\S+)",
            r"ip access-list extended \1",
            self.config,
        )
        self.lines = self.config.splitlines()
        return super().parse()
