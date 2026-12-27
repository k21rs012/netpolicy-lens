from __future__ import annotations

import re

from ..models import (
    AddressObject, CanonicalConfig, Confidence, Device, Interface, Trace,
    ParserCapabilities, ParserWarning, Policy, Route, Segment, ServiceObject, Zone,
)
from .asa_nat import parse_asa_nat
from ..models import ServiceMatch
from ..policy_utils import service_fields
from .services import resolve_services, service
from .base import BaseConfigParser
from .common import hostname_from, interface_networks, mask_to_prefix, network_value, slug
from .registry import ParserRegistry


FTD_HEADER = re.compile(r"(?mi)^(?:FTD Version|Firepower Threat Defense|: Device Manager Version)")


class CiscoASABaseParser(BaseConfigParser):
    network_os = "asa"
    capabilities = ParserCapabilities(
        parser_id="cisco_asa", label="Cisco ASA", interfaces=True, zones=True,
        routes=True, acl=True, firewall_policy=True, nat=True,
        address_objects=True, service_objects=True, ipv6=True,
    )

    @classmethod
    def detect(cls, config: str) -> float:
        if cls.network_os == "asa" and FTD_HEADER.search(config):
            return 0.0
        score = 0.0
        score += 0.5 if re.search(r"(?mi)^(?:ASA Version|: Written by enable_15|Cryptochecksum:)", config) else 0
        score += 0.2 if re.search(r"(?m)^[ \t]*nameif \S+", config) else 0
        score += 0.25 if re.search(r"(?m)^[ \t]*nat \([^,]+,[^)]+\) ", config) else 0
        score += 0.15 if re.search(r"(?m)^access-group \S+ (?:in|out) interface \S+", config) else 0
        score += 0.15 if re.search(r"(?m)^object network \S+", config) else 0
        return min(score, 1.0)

    def _acl_address(self, tokens: list[str], pos: int) -> tuple[str, int]:
        if pos >= len(tokens) or tokens[pos] in {"any", "any4", "any6"}:
            return "any", pos + 1
        if tokens[pos] == "host" and pos + 1 < len(tokens):
            value = tokens[pos + 1]
            return f"{value}/128" if ":" in value else f"{value}/32", pos + 2
        if tokens[pos] in {"object", "object-group"} and pos + 1 < len(tokens):
            return tokens[pos + 1], pos + 2
        if pos + 1 < len(tokens) and re.fullmatch(r"\d+(?:\.\d+){3}", tokens[pos + 1]):
            return network_value(tokens[pos], tokens[pos + 1]), pos + 2
        return tokens[pos], pos + 1

    def _acl(self, device: str, name: str, body: str, number: int, sequence: int,
             definitions: dict[str, list[ServiceMatch]], groups: dict[str, list[str]]) -> Policy | None:
        tokens = body.split()
        if tokens and tokens[0] == "line" and len(tokens) > 2 and tokens[1].isdigit():
            sequence, tokens = int(tokens[1]), tokens[2:]
        standard = bool(tokens and tokens[0] == "standard")
        if tokens and tokens[0] in {"extended", "standard"}:
            tokens = tokens[1:]
        if len(tokens) < 2 or tokens[0] not in {"permit", "deny"}:
            return None
        families = {int(token[-1]) for token in tokens if token in {"any4", "any6"}}
        family = next(iter(families)) if len(families) == 1 else None
        if standard:
            action = tokens[0]; src, _ = self._acl_address(tokens, 1)
            return Policy(id=f"{device}:{name}:{sequence}", device=device, name=name,
                sequence=sequence, src=[src], dst=["any"], protocol=["ip"], action=action, ip_version=family,
                trace=self.trace(number, body))
        action, protocol = tokens[0], tokens[1]
        pos = 2

        def acl_ports(index: int) -> tuple[list[str], int]:
            if index >= len(tokens) or tokens[index] not in {"eq", "range", "lt", "gt", "neq"}:
                return ["any"], index
            op = tokens[index]
            size = 2 if op == "range" else 1
            ports = tokens[index+1:index+1+size]
            if len(ports) != size:
                return ["any"], index
            return [ports[0] if op == "eq" else f"{op} {'-'.join(ports)}"], index + size + 1

        terms = []
        if protocol in {"object", "object-group"} and len(tokens) > 2:
            terms = resolve_services([tokens[2]], definitions, groups)
            pos = 3
        src, pos = self._acl_address(tokens, pos)
        src_ports, pos = acl_ports(pos)
        dst, pos = self._acl_address(tokens, pos)
        dst_ports, pos = acl_ports(pos)
        if not terms and pos + 1 < len(tokens) and tokens[pos] == "object-group":
            terms = resolve_services([tokens[pos+1]], definitions, groups)
            terms = [term.model_copy(update={"src_ports": src_ports}) for term in terms
                     if term.protocol in {protocol, "ip", "any"} or term.unresolved]
            if not terms:
                terms = [ServiceMatch(protocol=protocol, unresolved=tokens[pos+1])]
            pos += 2
        if not terms:
            terms = [ServiceMatch(protocol=protocol, src_ports=src_ports, dst_ports=dst_ports)]
        remaining = [token for token in tokens[pos:] if token not in {"log", "inactive"}]
        states = ["established"] if "established" in remaining else []
        remaining = [token for token in remaining if token != "established"]
        return Policy(id=f"{device}:{name}:{sequence}", device=device, name=name,
            sequence=sequence, src=[src], dst=[dst], ip_version=family, **service_fields(terms),
            action=action, states=states, enabled="inactive" not in tokens,
            confidence=Confidence.PARTIAL if remaining or len(families) > 1 else Confidence.EXACT,
            trace=self.trace(number, body))

    def parse(self) -> CanonicalConfig:
        hostname = hostname_from(self.config, self.source_file)
        device = Device(id=slug(hostname), hostname=hostname, vendor="cisco",
            network_os=self.network_os, source_file=self.source_file)
        device.features["dynamic_routing"] = bool(re.search(r"(?m)^router (?:ospf|bgp|eigrp|rip)\b", self.config))
        interfaces: list[Interface] = []
        routes: list[Route] = []
        policies: list[Policy] = []
        nat_commands: list[tuple[str | None, Trace]] = []
        objects: list[AddressObject] = []
        services: list[ServiceObject] = []
        unsupported: list[ParserWarning] = []
        current_if: Interface | None = None
        current_object: AddressObject | None = None
        current_service: ServiceObject | None = None
        definitions: dict[str, list[ServiceMatch]] = {}
        groups: dict[str, list[str]] = {}
        pending_acls = []
        acl_bindings: list[tuple[str, str, str]] = []
        for number, raw in enumerate(self.lines, 1):
            line = raw.strip()
            if not line or line.startswith("!"):
                continue
            if match := re.match(r"interface\s+(.+)", line):
                current_if = Interface(device=device.id, name=match.group(1), trace=self.trace(number, raw))
                interfaces.append(current_if); current_object = None; current_service = None; continue
            if match := re.match(r"object(?:-group)? network\s+(\S+)", line):
                # show running-config can reopen an object later for its NAT stanza.
                current_object = next((obj for obj in objects if obj.name == match[1]), None)
                if current_object is None:
                    current_object = AddressObject(device=device.id, name=match[1], values=[])
                    objects.append(current_object)
                current_if = None; current_service = None; continue
            if match := re.match(r"object(?:-group)? service\s+(\S+)(?:\s+(tcp|udp|tcp-udp))?", line):
                current_service = ServiceObject(device=device.id, name=match.group(1),
                    protocol=match.group(2) or "ip", ports=[])
                definitions[current_service.name] = []
                services.append(current_service); current_if = None; current_object = None; continue
            if not raw.startswith((" ", "\t")):
                current_if = None; current_object = None; current_service = None
            if line.startswith("nat "):
                nat_commands.append((current_object.name if current_object else None, self.trace(number, raw)))
                continue
            if current_if:
                if line in {"shutdown", "no shutdown"}:
                    current_if.disabled = line == "shutdown"
                elif match := re.match(r"description\s+(.+)", line): current_if.description = match.group(1)
                elif match := re.match(r"nameif\s+(\S+)", line): current_if.zone = match.group(1)
                elif match := re.match(r"security-level\s+(\d+)", line): current_if.security_level = int(match.group(1))
                elif line.startswith("ip address dhcp"): continue
                elif match := re.match(r"ip address\s+(\S+)\s+(\S+)", line):
                    current_if.addresses.append(f"{match.group(1)}/{mask_to_prefix(match.group(2))}")
                elif match := re.match(r"ipv6 address\s+(\S+)", line): current_if.addresses.append(match.group(1))
                continue
            if current_object:
                if match := re.match(r"host\s+(\S+)", line): current_object.values.append(network_value(match.group(1) + "/32"))
                elif match := re.match(r"subnet\s+(\S+)\s+(\S+)", line): current_object.values.append(network_value(match.group(1), match.group(2)))
                elif match := re.match(r"range\s+(\S+)\s+(\S+)", line): current_object.values.append(f"{match.group(1)}-{match.group(2)}")
                elif match := re.match(r"network-object host\s+(\S+)", line): current_object.values.append(network_value(match.group(1) + "/32"))
                elif match := re.match(r"group-object\s+(\S+)", line): current_object.values.append(match[1])
                elif match := re.match(r"network-object object\s+(\S+)", line): current_object.values.append(match.group(1))
                elif match := re.match(r"network-object\s+(\S+)\s+(\S+)", line): current_object.values.append(network_value(match.group(1), match.group(2)))
                continue
            if current_service:
                name = current_service.name
                if match := re.fullmatch(r"(?:service-object object|group-object)\s+(\S+)", line):
                    groups.setdefault(name, []).append(match[1])
                elif match := re.fullmatch(
                    r"(?:service|service-object) (tcp|udp|tcp-udp)(?: source (eq \S+|range \S+ \S+))?"
                    r"(?: destination (eq \S+|range \S+ \S+))?", line):
                    proto, src, dst = match.groups()
                    for protocol in proto.split("-"):
                        definitions[name].append(service(protocol, (dst or "any").removeprefix("eq ").removeprefix("range ").replace(" ", "-"),
                                                         (src or "any").removeprefix("eq ").removeprefix("range ").replace(" ", "-")))
                elif match := re.fullmatch(r"port-object (eq \S+|range \S+ \S+)", line):
                    for proto in current_service.protocol.split("-"):
                        definitions[name].append(service(proto, match[1].removeprefix("eq ").removeprefix("range ").replace(" ", "-")))
                elif not line.startswith(("description ", "remark ")):
                    definitions[name].append(ServiceMatch(protocol="any", unresolved=name))
                continue
            if match := re.match(r"access-list\s+(\S+)\s+(.+)", line):
                pending_acls.append((number, raw, match[1], match[2]))
                continue
            if match := re.match(r"access-group\s+(\S+)\s+(in|out)\s+interface\s+(\S+)", line):
                acl_bindings.append((match.group(1), match.group(3), match.group(2))); continue
            if match := re.match(r"access-group\s+(\S+)\s+global", line):
                acl_bindings.append((match.group(1), "global", "global")); continue
            if line == "same-security-traffic permit inter-interface":
                device.features["same_security_inter_interface"] = True; continue
            if match := re.match(r"route\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", line):
                routes.append(Route(device=device.id, destination=network_value(match.group(2), match.group(3)),
                    next_hop=match.group(4), interface=match.group(1), trace=self.trace(number, raw))); continue

        for obj in services:
            terms = resolve_services([obj.name], definitions, groups)
            obj.protocol = ",".join(dict.fromkeys(term.protocol for term in terms))
            obj.ports = list(dict.fromkeys(p for term in terms for p in term.dst_ports))
        for number, raw, name, body in pending_acls:
            parsed = self._acl(device.id, name, body, number, len(policies) + 10, definitions, groups)
            if parsed:
                parsed.trace = self.trace(number, raw)
                policies.append(parsed)
            if not parsed or any(t.unresolved for t in parsed.services):
                unsupported.append(ParserWarning(device=device.id, line=number, config=raw,
                    reason="unsupported ASA ACL statement or unresolved service", parser=self.parser_id))

        segments: list[Segment] = []
        zones: list[Zone] = []
        for interface in interfaces:
            if interface.zone:
                interface.segment_id = f"{device.id}-zone-{slug(interface.zone)}"
                segments.append(Segment(id=interface.segment_id, name=interface.zone, type="zone",
                    device=device.id, networks=interface_networks(interface.addresses)))
                zones.append(Zone(device=device.id, name=interface.zone,
                    interfaces=[interface.name], segment_id=interface.segment_id, trace=interface.trace))
        nat = parse_asa_nat(device.id, self.parser_id, nat_commands, interfaces, objects, segments, unsupported)
        for name, interface_name, direction in acl_bindings:
            for interface in interfaces:
                if interface.zone == interface_name:
                    (interface.acl_in if direction == "in" else interface.acl_out).append(name)
        bound_policies: list[Policy] = []
        for policy in policies:
            matches = [binding for binding in acl_bindings if binding[0] == policy.name]
            if not matches: bound_policies.append(policy); continue
            for _, interface_name, direction in matches:
                item = policy.model_copy(deep=True); item.interface, item.direction = interface_name, direction
                item.chain_id = f"{direction}:{interface_name}:{item.name}"
                if len(matches) > 1: item.id = f"{policy.id}:{direction}:{interface_name}"
                interface = next((value for value in interfaces if value.zone == interface_name), None)
                if interface and interface.segment_id and direction == "in": item.src_segments = [interface.segment_id]
                if interface and interface.segment_id and direction == "out": item.dst_segments = [interface.segment_id]
                bound_policies.append(item)
        policies = bound_policies
        object_values = {item.name: item.values for item in objects}
        for policy in policies:
            policy.src = [value for name in policy.src for value in object_values.get(name, [name])]
            policy.dst = [value for name in policy.dst for value in object_values.get(name, [name])]
        return CanonicalConfig(device=device, interfaces=interfaces, segments=segments, zones=zones,
            routes=routes, policies=policies, nat=nat, address_objects=objects,
            service_objects=services, unsupported=unsupported)


@ParserRegistry.register
class CiscoASAParser(CiscoASABaseParser):
    parser_id = "cisco_asa"


@ParserRegistry.register
class CiscoFTDParser(CiscoASABaseParser):
    parser_id = "cisco_ftd"
    network_os = "ftd"
    capabilities = CiscoASABaseParser.capabilities.model_copy(
        update={"parser_id": "cisco_ftd", "label": "Cisco FTD"}
    )

    @classmethod
    def detect(cls, config: str) -> float:
        base = super().detect(config)
        if FTD_HEADER.search(config):
            return min(1.0, 0.65 + base)
        return min(max(base - 0.1, 0.0) + (0.2 if "access-control-policy" in config else 0), 1.0)
