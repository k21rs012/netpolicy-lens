from __future__ import annotations

import ipaddress
import re
from collections import Counter

from ..models import CanonicalConfig, Confidence, Device, Interface, NATRule, ParserCapabilities, ParserWarning, Policy, Route, Segment, VLAN
from ..policy_utils import SERVICE_PORTS
from .base import BaseConfigParser
from .common import hostname_from, interface_networks, mask_to_prefix, slug, wildcard_to_network
from .registry import ParserRegistry


def _acl_address(tokens: list[str], pos: int) -> tuple[str, int]:
    if pos >= len(tokens) or tokens[pos] == "host" and pos + 1 == len(tokens):
        raise ValueError("ACLのアドレスが不足しています")
    if tokens[pos] == "any":
        return "any", pos + 1
    if tokens[pos] == "host" and pos + 1 < len(tokens):
        value = tokens[pos + 1]
        return f"{value}/128" if ":" in value else f"{value}/32", pos + 2
    if pos + 1 < len(tokens) and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", tokens[pos + 1]):
        try:
            return wildcard_to_network(tokens[pos], tokens[pos + 1]), pos + 2
        except ValueError:
            pass
    return tokens[pos], pos + 1


def _acl_ports(tokens: list[str], pos: int, *, source: bool = False) -> tuple[list[str], int]:
    if pos >= len(tokens) or tokens[pos] not in {"eq", "neq", "range", "lt", "gt"}:
        return ["any"], pos
    op = tokens[pos]
    pos += 1
    values = []
    while pos < len(tokens):
        token = tokens[pos].lower()
        if token in SERVICE_PORTS:
            value = SERVICE_PORTS[token]
        elif token.isdecimal() and len(token) <= 5 and int(token) <= 65535:
            value = int(token)
        else:
            break
        values.append(value)
        pos += 1
        if op != "eq" and len(values) == (2 if op == "range" else 1):
            break
    if op == "eq" and pos < len(tokens):
        following = tokens[pos]
        if source:
            valid_next = following in {"any", "host"} or "." in following or ":" in following
        else:
            valid_next = following in {"log", "log-input", "established", "time-range", "dscp", "precedence"}
        if not valid_next:
            raise ValueError("ACLのポート一覧を解釈できません")
    if not values or (op == "range" and (len(values) != 2 or values[0] > values[1])):
        raise ValueError(f"ACLのポート指定を解釈できません ({op})")
    if op == "eq":
        return [f"eq {v}" if source else str(v) for v in values], pos
    return [f"{op} {'-'.join(map(str, values))}"], pos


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
            if current_if:
                if match := re.match(r"description\s+(.+)", line): current_if.description = match.group(1)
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
                parsed = self._parse_acl_rule(device.id, current_acl, line, number, acl_seq, current_acl_standard)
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
                parsed = self._parse_acl_rule(device.id, acl_name, match.group(2), number, len(policies), standard)
                if parsed:
                    parsed.ip_version = 4
                    policies.append(parsed)
                else: unsupported.append(ParserWarning(device=device.id, line=number, config=line, reason="unsupported ACL statement", parser=self.parser_id))
                continue
            if re.match(r"ip route(?: vrf \S+)?\s+\S+\s+\S+\s+\S+", line):
                tokens = line.split()[2:]; vrf = None
                if tokens and tokens[0] == "vrf": vrf, tokens = tokens[1], tokens[2:]
                destination, mask, rest = tokens[0], tokens[1], tokens[2:]
                try: dest = str(ipaddress.ip_network(f"{destination}/{mask}", strict=False))
                except ValueError: dest = destination
                target_is_ip = bool(rest and re.fullmatch(r"[0-9a-fA-F:.]+", rest[0]))
                interface = None if target_is_ip or not rest else rest[0]
                next_hop = rest[0] if target_is_ip else rest[1] if len(rest) > 1 and re.fullmatch(r"[0-9a-fA-F:.]+", rest[1]) else None
                consumed = 1 if target_is_ip else 2 if next_hop else 1
                metric = int(rest[consumed]) if len(rest) > consumed and rest[consumed].isdigit() else None
                routes.append(Route(device=device.id, destination=dest, next_hop=next_hop,
                    interface=interface, metric=metric, vrf=vrf, trace=self.trace(number, raw)))
                continue
            if match := re.match(r"ip nat inside source static (tcp|udp) (\S+) (\d+) (\S+) (\d+)", line):
                nat_rules.append(NATRule(device=device.id, name=f"static-{number}", type="source",
                    original_src=match.group(2), translated_src=match.group(4), protocol=match.group(1),
                    original_port=int(match.group(3)), translated_port=int(match.group(5)), trace=self.trace(number, raw)))
                continue
            if match := re.match(r"ip nat inside source static (\S+) (\S+)", line):
                nat_rules.append(NATRule(device=device.id, name=f"static-{number}", type="source",
                    original_src=match.group(1), translated_src=match.group(2), trace=self.trace(number, raw)))
                continue
            if match := re.match(r"ip nat inside source (?:list|route-map) (\S+) interface (\S+) overload", line):
                nat_rules.append(NATRule(device=device.id, name=f"overload-{match.group(1)}", type="source",
                    original_src=match.group(1), translated_src=f"interface:{match.group(2)}", trace=self.trace(number, raw)))
                continue
            if not current_acl and re.match(r"(?:\d+\s+)?(?:permit|deny)\s+", line):
                unsupported.append(ParserWarning(device=device.id, line=number, config=line,
                    reason="ACL名のないルールです。所属ACLを確認してください", parser=self.parser_id))
            if line.startswith(("ip nat ", "ipv6 access-list ", "access-list ")):
                unsupported.append(ParserWarning(device=device.id, line=number, config=line,
                    reason="unsupported security statement", parser=self.parser_id))

        counts = Counter((p.name, p.ip_version, p.sequence) for p in policies)
        ambiguous = {(p.name, p.ip_version) for p in policies if counts[p.name, p.ip_version, p.sequence] > 1}
        id_counts = Counter(p.id for p in policies)
        for policy in policies:
            if policy.unsupported_matches:
                warnings.append(ParserWarning(device=device.id, line=policy.trace.line_start,
                    config=policy.trace.raw_config, reason=policy.unsupported_matches[0], parser=self.parser_id))
            if id_counts[policy.id] > 1:
                policy.id += f":line-{policy.trace.line_start}"
            if (policy.name, policy.ip_version) in ambiguous:
                policy.confidence = Confidence.PARTIAL
                policy.order = policy.trace.line_start
                policy.unsupported_matches.append("ACL番号が重複し、適用順序を確定できません")
                if counts[policy.name, policy.ip_version, policy.sequence] > 1:
                    warnings.append(ParserWarning(device=device.id, line=policy.trace.line_start,
                        config=policy.trace.raw_config, reason=f"ACL {policy.name} の番号 {policy.sequence} が重複しています。適用順序は未確定です",
                        parser=self.parser_id))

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
        bound_policies: list[Policy] = []
        for policy in policies:
            matches = [(iface, direction) for iface in interfaces
                       for direction, names in iface.acl_by_family.get(policy.ip_version, {}).items()
                       if policy.name in names]
            if not matches: bound_policies.append(policy); continue
            for iface, direction in matches:
                interface, segment_id = iface.name, iface.segment_id
                item = policy.model_copy(deep=True)
                item.interface, item.direction = interface, direction
                item.chain_id = f"{direction}:{interface}:{item.name}"
                if item.ip_version == 6:
                    item.chain_id = "ipv6:" + item.chain_id
                if len(matches) > 1: item.id = f"{policy.id}:{direction}:{interface}"
                if segment_id and direction == "in": item.src_segments = [segment_id]
                if segment_id and direction == "out": item.dst_segments = [segment_id]
                bound_policies.append(item)
        policies = bound_policies
        return CanonicalConfig(device=device, interfaces=interfaces, vlans=vlans, segments=segments,
            routes=routes, policies=policies, nat=nat_rules, warnings=warnings, unsupported=unsupported)

    def _parse_acl_rule(self, device: str, acl: str, line: str, number: int, previous: int,
                        standard: bool = False) -> Policy | None:
        tokens = line.split(); pos = 0
        sequence = previous + 10
        if tokens and tokens[0].isdigit(): sequence = int(tokens[0]); pos += 1
        if pos >= len(tokens) or tokens[pos] not in ("permit", "deny"): return None
        action = tokens[pos]; pos += 1
        policy = Policy(id=f"{device}:{acl}:{sequence}", device=device, name=acl,
                        sequence=sequence, action=action, trace=self.trace(number, line))
        try:
            if not standard:
                if pos >= len(tokens):
                    raise ValueError("ACLのプロトコルが不足しています")
                policy.protocol = [tokens[pos]]
                pos += 1
            src, pos = _acl_address(tokens, pos)
            policy.src = [src]
            if not standard:
                policy.src_ports, pos = _acl_ports(tokens, pos, source=True)
                dst, pos = _acl_address(tokens, pos)
                policy.dst = [dst]
                policy.dst_ports, pos = _acl_ports(tokens, pos)
        except ValueError as exc:
            # Keep the rule in order so a later permit cannot mask an incomplete deny.
            policy.confidence = Confidence.PARTIAL
            policy.unsupported_matches.append(str(exc))
            return policy
        remaining = [token for token in tokens[pos:] if token not in {"log", "log-input"}]
        policy.states = ["established"] if "established" in remaining else []
        if any(token != "established" for token in remaining):
            policy.confidence = Confidence.PARTIAL
        return policy


@ParserRegistry.register
class CiscoIOSParser(CiscoBaseParser):
    parser_id = "cisco_ios"

    @classmethod
    def detect(cls, config: str) -> float:
        score = super().detect(config)
        # IOS-XE also accepts much of the classic IOS syntax. A modern major
        # version is a tie-breaker, not a single-signal detector.
        if re.search(r"(?m)^version (?:1[6-9]|[2-9]\d)(?:\.\d+)*\s*$", config):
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
        if re.search(r"(?m)^version (?:1[5-9]|[2-9]\d)(?:\.\d+)*\s*$", config): base += 0.12
        return min(base, 1.0)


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
        result = super().parse()
        existing = {(route.destination, route.next_hop) for route in result.routes}
        for number, raw in enumerate(self.lines, 1):
            line = raw.strip()
            match = re.match(r"ip route\s+(\S+/\d+)\s+(?:\S+\s+)?(\d+\.\d+\.\d+\.\d+)", line)
            if match and (match.group(1), match.group(2)) not in existing:
                result.routes.append(Route(device=result.device.id, destination=match.group(1),
                    next_hop=match.group(2), trace=self.trace(number, raw)))
        return result
