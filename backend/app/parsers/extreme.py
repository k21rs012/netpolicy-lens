from __future__ import annotations

import ipaddress
import re
from collections import defaultdict

from ..models import CanonicalConfig, Confidence, Device, Interface, ParserCapabilities, ParserWarning, Policy, Route, Segment, VLAN
from .base import BaseConfigParser
from .common import hostname_from, interface_networks, network_value, slug
from .registry import ParserRegistry


def _add_address(iface: Interface, address: str, mask: str | None = None) -> bool:
    try:
        value = ipaddress.ip_interface(address if "/" in address or not mask else f"{address}/{mask}")
    except ValueError:
        return False
    if str(value) not in iface.addresses:
        iface.addresses.append(str(value))
    return True


def _acl_family(policy: Policy) -> int | None:
    families = set()
    for value in [*policy.src, *policy.dst]:
        try:
            families.add(ipaddress.ip_network(value, strict=False).version)
        except ValueError:
            continue
    return next(iter(families)) if len(families) == 1 else None


class ExtremeBaseParser(BaseConfigParser):
    network_os = "exos"
    capabilities = ParserCapabilities(parser_id="extreme_exos", label="ExtremeXOS",
        interfaces=True, vlans=True, routes=True, acl=True, ipv6=True)

    def parse(self) -> CanonicalConfig:
        match = re.search(r'(?m)^configure snmp sysName\s+"?([^"\s]+)', self.config)
        match = match or re.search(r"(?m)^snmp-server name\s+(.+)", self.config)
        hostname = match.group(1).strip('"') if match else hostname_from(self.config, self.source_file)
        device = Device(id=slug(hostname), hostname=hostname, vendor="extreme",
            network_os=self.network_os, source_file=self.source_file)
        device.features["dynamic_routing"] = bool(re.search(r"(?m)^(?:enable|configure) (?:ospf|bgp|isis|rip)\b|^router (?:ospf|bgp|isis|rip)\b", self.config))
        vlans: dict[int, VLAN] = {}
        vlan_names: dict[str, int] = {}
        svis: dict[int, Interface] = {}
        warnings: list[ParserWarning] = []
        routes: list[Route] = []
        policies: list[Policy] = []
        exos_bindings: list[tuple[str, str, str]] = []
        voss_bindings: list[tuple[int, int, str | None]] = []
        voss_aces: dict[tuple[int, int], dict[str, str | int]] = defaultdict(dict)
        voss_acl_direction: dict[int, str] = {}
        voss_acl_family: dict[int, int] = {}
        voss_acl_enabled: dict[int, bool] = {}
        current_if: Interface | None = None
        for number, raw in enumerate(self.lines, 1):
            line = raw.strip()
            if match := re.match(r"(?:create|configure) vlan\s+\"?([^\"\s]+)\"?\s+tag\s+(\d+)", line):
                vid = int(match.group(2)); vlan_names[match.group(1)] = vid
                vlans[vid] = VLAN(device=device.id, id=vid, name=match.group(1), trace=self.trace(number, raw)); continue
            if match := re.match(r"vlan create\s+(\d+)(?:\s+name\s+\"?([^\"\s]+))?", line):
                vid = int(match.group(1)); name = match.group(2) or f"VLAN{vid}"
                vlan_names[name] = vid; vlans[vid] = VLAN(device=device.id, id=vid, name=name, trace=self.trace(number, raw)); continue
            if match := re.fullmatch(r'configure vlan\s+"?([^"\s]+)"?\s+ipaddress\s+(\S+)(?:\s+(\S+))?', line):
                name, value, mask = match.groups()
                vid = vlan_names.get(name)
                if vid is None and name.isdigit() and int(name) in vlans:
                    vid = int(name)
                if vid is not None:
                    iface = svis.setdefault(vid, Interface(device=device.id, name=vlans[vid].name,
                        vlan_id=vid, trace=self.trace(number, raw)))
                    if not _add_address(iface, value, mask):
                        warnings.append(ParserWarning(device=device.id, parser=self.parser_id, line=number,
                            config=line, reason="VLANのアドレスを解決できません"))
                continue
            if match := re.fullmatch(r"interface Vlan\s*(\d+)", line, re.I):
                vid = int(match[1])
                vlans.setdefault(vid, VLAN(device=device.id, id=vid, name=f"VLAN{vid}", trace=self.trace(number, raw)))
                current_if = svis.setdefault(vid, Interface(device=device.id, name=f"Vlan{vid}", vlan_id=vid,
                                                            trace=self.trace(number, raw)))
                continue
            if current_if and (match := re.fullmatch(r"(?:ip|ipv6(?: interface)?) address\s+(\S+)(?:\s+(\S+))?", line)):
                if not _add_address(current_if, match[1], match[2]):
                    warnings.append(ParserWarning(device=device.id, parser=self.parser_id, line=number,
                        config=line, reason="VLANのアドレスを解決できません"))
                continue
            if not raw.startswith((" ", "\t")): current_if = None
            if match := re.fullmatch(
                r"ipv6 route (\S+)(?: cost (\d+))? next-hop (\S+)(?: vlan (\d+))? (enable|disable)", line
            ):
                if match[5] == "enable":
                    routes.append(Route(device=device.id, destination=network_value(match[1]), next_hop=match[3],
                        metric=int(match[2]) if match[2] else None, interface=f"Vlan{match[4]}" if match[4] else None,
                        trace=self.trace(number, raw)))
                continue
            if match := re.match(r"(?:configure iproute add|ip route)\s+(.+)", line):
                args = match[1].split()
                if len(args) < 2 or "disable" in args:
                    continue
                dest, hop = args[:2]
                if dest == "default":
                    dest = "::/0" if ":" in hop else "0.0.0.0/0"
                elif "/" not in dest and len(args) >= 3 and args[2] != "enable":
                    dest, hop = network_value(dest, args[1]), args[2]
                routes.append(Route(device=device.id, destination=network_value(dest), next_hop=hop,
                                    trace=self.trace(number, raw)))
                continue
            unknown = []
            if match := re.fullmatch(r'create access-list\s+(\S+)\s+"([^"]+)"\s+"(permit|deny);?"', line):
                name, fields, action = match.groups()
                conditions = {}
                for field in fields.split(";"):
                    if not field.strip():
                        continue
                    key, _, value = field.strip().partition(" ")
                    if key not in {"protocol", "source-address", "destination-address", "destination-port", "source-port"}:
                        unknown.append(field)
                    else:
                        conditions[key] = value.strip().removeprefix("eq ")
                policies.append(Policy(id=f"{device.id}:{name}:{number}", device=device.id,
                    name=name, sequence=number, src=[conditions.get("source-address", "any")],
                    dst=[conditions.get("destination-address", "any")], protocol=[conditions.get("protocol", "ip")],
                    src_ports=[conditions.get("source-port", "any")], dst_ports=[conditions.get("destination-port", "any")],
                    action=action, default_action="permit", unsupported_matches=unknown,
                    confidence=Confidence.PARTIAL if unknown else Confidence.EXACT, trace=self.trace(number, raw)))
                continue
            if match := re.match(r"create access-list\s+(\S+)\s+\"?(permit|deny)\s+(\S+)(.*)", line):
                name, action, protocol, tail = match.groups()
                src = re.search(r"source-address\s+(\S+)", tail); dst = re.search(r"destination-address\s+(\S+)", tail)
                port_match = re.search(r"destination-port\s+(?:eq\s+)?(\S+)", tail)
                policies.append(Policy(id=f"{device.id}:{name}:{number}", device=device.id,
                    name=name, sequence=number, src=[src.group(1).strip('"') if src else "any"],
                    dst=[dst.group(1).strip('"') if dst else "any"], protocol=[protocol.strip('"')],
                    dst_ports=[port_match.group(1).strip('"') if port_match else "any"], action=action,
                    default_action="permit", trace=self.trace(number, raw)))
                continue
            if match := re.match(r"configure access-list\s+(?:add\s+)?(\S+)\s+(?:vlan\s+|ports\s+)(\S+).*\s+(ingress|egress)$", line):
                exos_bindings.append((match.group(1), match.group(2), "in" if match.group(3) == "ingress" else "out")); continue
            if match := re.match(r"filter acl\s+(\d+)\s+type\s+(\S+)", line):
                acl = int(match[1])
                voss_acl_direction[acl] = "out" if "out" in match[2].lower() else "in"
                voss_acl_family[acl] = 6 if re.search(r"\bpktType\s+ipv6\b", line, re.I) else 4
                continue
            if match := re.fullmatch(r"(no |default )?filter acl (\d+) (enable|disable)", line):
                voss_acl_enabled[int(match[2])] = match[1] == "default " or (not match[1] and match[3] == "enable")
                continue
            if match := re.fullmatch(r"filter acl vlan\s+(\d+)\s+(\d+)(?:\s+(in|out))?", line):
                voss_bindings.append((int(match[2]), int(match[1]), match[3]))
                continue
            if match := re.fullmatch(r"(no |default )?filter acl ace\s+(\d+)\s+(\d+)(?:\s+(enable|disable))?", line):
                key = (int(match[2]), int(match[3]))
                if match[1] and not match[4]:
                    voss_aces.pop(key, None)
                    continue
                data = voss_aces[key]
                data.setdefault("line", number)
                if match[4]:
                    data["enabled"] = not match[1] and match[4] == "enable"
                continue
            if match := re.match(r"filter acl ace action\s+(\d+)\s+(\d+)\s+(permit|deny|drop)", line):
                data = voss_aces[(int(match.group(1)), int(match.group(2)))]; data["action"] = "permit" if match.group(3) == "permit" else "deny"; data["line"] = number; continue
            if match := re.match(r"filter acl ace (ip|ipv6|protocol)\s+(\d+)\s+(\d+)\s+(.+)", line):
                data = voss_aces[(int(match[2]), int(match[3]))]
                data["line"] = number
                if match[1] != "protocol":
                    data["family"] = 6 if match[1] == "ipv6" else 4
                tail = match[4]
                for key, attribute in (("src", "src-ipv6|src-ip|src"), ("dst", "dst-ipv6|dst-ip|dst"),
                                       ("protocol", "protocol|ip-protocol-type|nxt-hdr"),
                                       ("src_port", "(?:tcp-|udp-)?(?:src|source)-port"),
                                       ("port", "(?:tcp-|udp-)?(?:dst|destination)-port")):
                    if found := re.search(rf"(?:^|\s)({attribute})\s+(?:eq\s+)?(\S+)", tail):
                        value = found[2]
                        if found[1].startswith(("tcp-", "udp-")):
                            data["protocol"] = found[1][:3]
                        if key == "protocol":
                            value = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}.get(value, value)
                        data[key] = value
                        tail = tail[:found.start()] + tail[found.end():]
                if tail.strip():
                    data["unknown"] = tail.strip()
                continue
        segments: list[Segment] = []
        for vlan in vlans.values():
            svi = svis.get(vlan.id)
            if svi and svi.addresses:
                vlan.subnets = list(dict.fromkeys(interface_networks(svi.addresses)))
                primary = next((a for a in svi.addresses if ":" not in a), svi.addresses[0])
                vlan.gateway = primary.split("/")[0]
            seg_id = f"{device.id}-vlan-{vlan.id}"
            segments.append(Segment(id=seg_id, name=vlan.name, type="vlan", device=device.id,
                vlan_id=vlan.id, networks=vlan.subnets))
            if svi: svi.segment_id = seg_id
        segment_by_vlan = {segment.vlan_id: segment.id for segment in segments if segment.vlan_id is not None}
        interfaces = list(svis.values())
        interface_by_name = {interface.name: interface for interface in interfaces}
        definitions = policies
        for definition in definitions:
            definition.ip_version = _acl_family(definition)
        policies = [p for p in definitions if not any(p.name == b[0] for b in exos_bindings)]
        for acl, target, direction in dict.fromkeys(exos_bindings):
            segment_id = next((segment.id for segment in segments
                               if segment.name.lower() == target.strip('"').lower()), None)
            iface = interface_by_name.get(target)
            if iface: segment_id = iface.segment_id
            for definition in definitions:
                if definition.name != acl: continue
                policy = definition.model_copy(deep=True)
                if sum(b[0] == acl for b in exos_bindings) > 1:
                    policy.id += f":{direction}:{target}"
                policies.append(policy)
                policy.direction = direction; policy.interface = target
                policy.chain_id = f"{direction}:{target}:{acl}"
                if segment_id and direction == "in": policy.src_segments = [segment_id]
                if segment_id and direction == "out": policy.dst_segments = [segment_id]
        for (acl, ace), data in voss_aces.items():
            # VOSS enables the ACL itself by default, but not its ACEs.
            enabled = bool(data.get("enabled", False)) and voss_acl_enabled.get(acl, True)
            line = int(data["line"])
            if "enabled" not in data:
                warnings.append(ParserWarning(device=device.id, parser=self.parser_id, line=line,
                    config=self.lines[line - 1], reason=f"ACL {acl} / ACE {ace} に enable がないため判定対象外です"))
            family = voss_acl_family.get(acl, data.get("family", 4))
            if data.get("family", family) != family:
                data["unknown"] = "ACLとACEでIPバージョンが異なります"
            bindings = list(dict.fromkeys(b for b in voss_bindings if b[0] == acl))
            for binding in bindings or [None]:
                direction = (binding[2] or voss_acl_direction.get(acl, "in")) if binding else "unknown"
                vlan_id = binding[1] if binding else None
                segment_id = segment_by_vlan.get(vlan_id) if vlan_id is not None else None
                suffix = f":{direction}:{vlan_id}" if len(bindings) > 1 else ""
                policies.append(Policy(id=f"{device.id}:acl-{acl}:{ace}{suffix}", device=device.id,
                    name=f"acl-{acl}", sequence=ace, src=[str(data.get("src", "any"))],
                    dst=[str(data.get("dst", "any"))], protocol=[str(data.get("protocol", "ip"))],
                    ip_version=family, enabled=enabled,
                    confidence=Confidence.PARTIAL if data.get("unknown") else Confidence.EXACT,
                    unsupported_matches=[str(data["unknown"])] if data.get("unknown") else [],
                    src_ports=[str(data.get("src_port", "any"))],
                    dst_ports=[str(data.get("port", "any"))], action=str(data.get("action", "unknown")),
                    direction=direction, interface=f"Vlan{vlan_id}" if vlan_id is not None else None,
                    src_segments=[segment_id] if segment_id and direction == "in" else [],
                    dst_segments=[segment_id] if segment_id and direction == "out" else [],
                    chain_id=f"{direction}:vlan-{vlan_id}:acl-{acl}" if binding else None,
                    trace=self.trace(line, self.lines[line - 1])))
        return CanonicalConfig(device=device, interfaces=interfaces, vlans=list(vlans.values()),
            segments=segments, routes=routes, policies=policies, warnings=warnings)


@ParserRegistry.register
class ExtremeEXOSParser(ExtremeBaseParser):
    parser_id = "extreme_exos"

    @classmethod
    def detect(cls, config: str) -> float:
        score = 0.55 if re.search(r"(?m)^(?:create|configure) vlan .+ tag \d+", config) else 0
        score += 0.25 if re.search(r"(?m)^configure (?:snmp sysName|vlan|ports)", config) else 0
        score += 0.15 if re.search(r"(?m)^configure iproute add", config) else 0
        return min(score, 1.0)


@ParserRegistry.register
class ExtremeVOSSParser(ExtremeBaseParser):
    parser_id = "extreme_voss"
    network_os = "voss"
    capabilities = ExtremeBaseParser.capabilities.model_copy(
        update={"parser_id": "extreme_voss", "label": "Extreme VOSS"}
    )

    @classmethod
    def detect(cls, config: str) -> float:
        score = 0.55 if re.search(r"(?m)^vlan create \d+", config) else 0
        score += 0.25 if re.search(r"(?m)^snmp-server name ", config) else 0
        score += 0.15 if re.search(r"(?m)^interface Vlan \d+", config) else 0
        return min(score, 1.0)
