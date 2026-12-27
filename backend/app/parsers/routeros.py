from __future__ import annotations

import re
from ipaddress import ip_network
from collections import defaultdict

from ..models import (
    AddressObject, CanonicalConfig, Confidence, Device, Interface, NATRule,
    ParserCapabilities, ParserWarning, Policy, Route, Segment, VLAN,
)
from .base import BaseConfigParser
from .common import hostname_from, interface_networks, key_value_tokens, slug
from .registry import ParserRegistry


def _addresses(values: dict[str, str], family: int, side: str,
               lists: dict[tuple[int, str], list[str]]) -> tuple[list[str], bool]:
    direct = values.get(f"{side}-address", "")
    name = values.get(f"{side}-address-list", "")
    if not name:
        return [direct.lstrip("!") or "any"], direct.startswith("!")
    members = lists.get((family, name.lstrip("!")))
    if members is None:
        return [("ipv6:" if family == 6 else "") + name.lstrip("!")], name.startswith("!")
    if not direct:
        return members, name.startswith("!")
    # Two match fields on one rule are conjunctive. De Morgan avoids
    # enumerating the entire address space for two inverted conditions.
    if name.startswith("!") and direct.startswith("!"):
        return [*members, direct[1:]], True
    try:
        network = ip_network(direct.lstrip("!"), strict=False)
        ranges = [ip_network(item, strict=False) for item in members]
        if any(net.version != family for net in [network, *ranges]):
            return ["unknown"], False
        if not name.startswith("!") and not direct.startswith("!"):
            return [str(net if net.subnet_of(network) else network)
                    for net in ranges if net.overlaps(network)], False
        include, exclude = ([network], ranges) if name.startswith("!") else (ranges, [network])
        for other in exclude:
            include = [part for net in include if not net.subnet_of(other)
                       for part in (net.address_exclude(other) if net.overlaps(other) else [net])]
        return list(map(str, include)), False
    except ValueError:
        return ["unknown"], False


def _interfaces(values: dict[str, str], direction: str, lists: dict[str, list[str]],
                unsupported: list[str]) -> list[str]:
    direct = values.get(f"{direction}-interface")
    key = f"{direction}-interface-list"
    name = values.get(key)
    if not name:
        return [direct] if direct else []
    members = lists.get(name.lstrip("!"))
    if members is None or direct:
        unsupported.append(key)
        return [direct] if direct else []
    if name.startswith("!"):
        return ["!" + member for member in members]
    # An omitted condition is unrestricted. An explicitly empty list matches nothing.
    return members or [""]


def _ports(value: str) -> list[str]:
    return [value] if value.startswith("!") else value.split(",")


@ParserRegistry.register
class MikroTikRouterOSParser(BaseConfigParser):
    parser_id = "mikrotik_routeros"
    capabilities = ParserCapabilities(parser_id=parser_id, label="MikroTik RouterOS",
        interfaces=True, vlans=True, routes=True, acl=True, firewall_policy=True,
        nat=True, address_objects=True, ipv6=True)

    @classmethod
    def detect(cls, config: str) -> float:
        score = 0.45 if re.search(r"(?m)^# (?:RouterOS|software id =|system id =|[^\n]* by RouterOS\s+\d)", config) else 0
        score += 0.25 if re.search(r"(?m)^/ip firewall (?:filter|nat)", config) else 0
        score += 0.2 if re.search(r"(?m)^/interface (?:vlan|bridge)", config) else 0
        score += 0.1 if re.search(r"(?m)^/system identity", config) else 0
        return min(score, 1.0)

    def parse(self) -> CanonicalConfig:
        identity = re.search(r"(?m)^/system identity(?:\s*\n)?set .*?name=\"?([^\s\"]+)", self.config)
        hostname = identity.group(1) if identity else hostname_from(self.config, self.source_file)
        device = Device(id=slug(hostname), hostname=hostname, vendor="mikrotik",
            network_os="routeros", source_file=self.source_file)
        device.features["dynamic_routing"] = bool(re.search(r"(?m)^/routing (?:bgp|ospf|rip)\b", self.config))
        interfaces: dict[str, Interface] = {}
        vlans: dict[int, VLAN] = {}
        routes: list[Route] = []
        policies: list[Policy] = []
        nat: list[NATRule] = []
        address_values: dict[tuple[int, str], list[str]] = {}
        interface_lists: dict[str, list[str]] = defaultdict(list)
        interface_vrfs: dict[str, str] = {}
        section = ""
        logical_lines: list[tuple[int, int, str]] = []
        pending = ""; start = 0
        for number, raw in enumerate(self.lines, 1):
            stripped = raw.rstrip()
            if pending:
                # RouterOS can wrap immediately after "=" or within a value.
                # Preserve the separator before the backslash; do not add one.
                pending += stripped.lstrip()
            else:
                pending = stripped; start = number
            if pending.endswith("\\"):
                pending = pending[:-1]; continue
            logical_lines.append((start, number, pending)); pending = ""
        if pending: logical_lines.append((start, len(self.lines), pending))
        pending_policies: list[tuple[int, int, str, dict[str, str], int]] = []
        unsupported_lines = []
        pending_nat: list[tuple[int, str, dict[str, str]]] = []
        for number, line_end, raw in logical_lines:
            line = raw.strip()
            if not line or line.startswith("#"): continue
            if line.startswith("/"):
                parts = re.split(r"\s+(?=(?:add|set)\s)", line, maxsplit=1)
                section = parts[0]
                if len(parts) == 1:
                    if re.search(r"\s(?:add|set)=", line):
                        if line.startswith(("/ip firewall filter ", "/ipv6 firewall filter ")):
                            # Keep a malformed filter at its position rather than
                            # falling through to RouterOS's implicit accept.
                            family = 6 if line.startswith("/ipv6") else 4
                            pending_policies.append((number, line_end, raw, {"invalid-filter": line}, family))
                        unsupported_lines.append(ParserWarning(device=device.id, line=number, config=line,
                            reason="RouterOSのコマンド形式を確認してください", parser=self.parser_id))
                    continue
                line = parts[1]
            if not line.startswith(("add ", "set ")): continue
            route_section = section in {"/ip route", "/ipv6 route"}
            values = key_value_tokens(line, flags=("blackhole",) if route_section else ())
            disabled = values.get("disabled", "no").lower() in {"yes", "true"}
            family = 6 if section.startswith("/ipv6 ") else 4
            if section == "/interface vlan" and line.startswith("add "):
                name = values.get("name", f"vlan{values.get('vlan-id', number)}")
                vid = int(values.get("vlan-id", "0")); vlans[vid] = VLAN(device=device.id, id=vid, name=name, trace=self.trace(number, raw))
                interfaces[name] = Interface(device=device.id, name=name, vlan_id=vid, trace=self.trace(number, raw))
            elif section in {"/ip address", "/ipv6 address"} and line.startswith("add "):
                if values.get("disabled", "no").lower() in {"yes", "true"}: continue
                name, address = values.get("interface", "unknown"), values.get("address")
                interface = interfaces.setdefault(name, Interface(device=device.id, name=name, trace=self.trace(number, raw)))
                if address:
                    # RouterOS exports omit the default IPv6 /64 prefix.
                    if family == 6 and "/" not in address:
                        address += "/64"
                    interface.addresses.append(address)
            elif route_section and line.startswith("add "):
                if disabled:
                    continue
                discard = values.get("type") == "blackhole" or values.get("blackhole") in {"yes", "true"}
                routes.append(Route(device=device.id, destination=values.get("dst-address", "::/0" if family == 6 else "0.0.0.0/0"),
                    route_type="blackhole" if discard else "unicast",
                    next_hop=None if discard else values.get("gateway"),
                    vrf=None if values.get("routing-table", "main") == "main" else values.get("routing-table"),
                    metric=int(values["distance"]) if values.get("distance", "").isdigit() else None,
                    trace=self.trace(number, raw)))
            elif section == "/ip vrf" and line.startswith("add "):
                for member in values.get("interfaces", "").split(","):
                    if member: interface_vrfs[member] = values.get("name", "main")
            elif section in {"/ip firewall address-list", "/ipv6 firewall address-list"} and line.startswith("add "):
                members = address_values.setdefault((family, values.get("list", "unnamed")), [])
                if not disabled:
                    members.append(values.get("address", "unknown"))
            elif section == "/interface list" and line.startswith("add "):
                interface_lists.setdefault(values.get("name", "unnamed"), [])
            elif section == "/interface list member" and line.startswith("add "):
                members = interface_lists[values.get("list", "unnamed")]
                if not disabled:
                    members.append(values.get("interface", "unknown"))
            elif section in {"/ip firewall filter", "/ipv6 firewall filter"} and line.startswith("add "):
                pending_policies.append((number, line_end, raw, values, family))
            elif section == "/ip firewall nat" and line.startswith("add "):
                pending_nat.append((number, raw, values))
        for number, raw, values in pending_nat:
            unsupported: list[str] = []
            in_names = _interfaces(values, "in", interface_lists, unsupported)
            out_names = _interfaces(values, "out", interface_lists, unsupported)
            action = values.get("action", "nat")
            nat.append(NATRule(device=device.id, name=values.get("comment", f"nat-{number}"),
                type="exclude" if action == "accept" else "destination" if values.get("chain") == "dstnat" else "source",
                stage="destination" if values.get("chain") == "dstnat" else "source",
                dynamic_port=action in {"src-nat", "masquerade"},
                translated_port=int(values["to-ports"]) if values.get("to-ports", "").isdigit() else None,
                unsupported_matches=[
                    *[key for key in values if key not in {"chain", "action", "src-address", "dst-address", "to-addresses", "to-ports", "protocol", "src-port", "dst-port", "in-interface", "out-interface", "in-interface-list", "out-interface-list", "disabled", "comment", "log", "log-prefix"}],
                    *(["unsupported NAT action/chain"] if action not in {"accept", "src-nat", "dst-nat", "masquerade"} or values.get("chain") not in {"srcnat", "dstnat"} else []),
                    *(["unsupported NAT port range"] if values.get("to-ports") and not values["to-ports"].isdigit() else []),
                    *unsupported,
                ],
                original_src=values.get("src-address", "any"), original_dst=values.get("dst-address", "any"),
                translated_src=("masquerade" if action == "masquerade" else values.get("to-addresses")) if values.get("chain") != "dstnat" else None,
                translated_dst=values.get("to-addresses") if values.get("chain") == "dstnat" else None,
                protocol=values.get("protocol", "any"), ip_version=4, sequence=number,
                source_ports=_ports(values["src-port"]) if values.get("src-port") else [],
                destination_ports=_ports(values["dst-port"]) if values.get("dst-port") else [],
                in_interfaces=in_names, out_interfaces=out_names,
                disabled=values.get("disabled", "no").lower() in {"yes", "true"},
                trace=self.trace(number, raw)))
        for number, line_end, raw, values, family in pending_policies:
            if values.get("disabled", "no").lower() in {"yes", "true"}: continue
            action = values.get("action", "drop"); chain = values.get("chain", "forward")
            action_map = {"accept": "permit", "fasttrack-connection": "permit", "drop": "deny",
                          "reject": "reject", "tarpit": "deny", "jump": "jump", "return": "return"}
            canonical_action = "unknown" if "invalid-filter" in values else action_map.get(action, "continue")
            terminal = canonical_action not in {"continue", "return"}
            src, src_negate = _addresses(values, family, "src", address_values)
            dst, dst_negate = _addresses(values, family, "dst", address_values)
            unsupported = []
            in_names = _interfaces(values, "in", interface_lists, unsupported)
            out_names = _interfaces(values, "out", interface_lists, unsupported)
            supported = {"chain", "action", "disabled", "src-address", "dst-address", "src-address-list",
                         "dst-address-list", "protocol", "src-port", "dst-port", "in-interface", "out-interface",
                         "in-interface-list", "out-interface-list", "connection-state", "jump-target", "comment"}
            confidence = Confidence.PARTIAL if unsupported or set(values) - supported else Confidence.EXACT
            policies.append(Policy(id=f"{device.id}:filter:{number}", device=device.id,
                name=values.get("comment", chain), sequence=number, order=len(policies) + 1,
                src=src, dst=dst, unsupported_matches=unsupported,
                src_negate=src_negate, dst_negate=dst_negate,
                protocol=[values.get("protocol", "ip")], src_ports=_ports(values.get("src-port", "any")),
                dst_ports=_ports(values.get("dst-port", "any")),
                action=canonical_action, direction="forward" if chain == "forward" else "unknown",
                interface=values.get("in-interface") or values.get("out-interface"),
                in_interfaces=in_names, out_interfaces=out_names,
                chain_id=f"routeros{'6' if family == 6 else ''}:{chain}", ip_version=family, default_action="permit" if chain == "forward" else "unknown",
                terminal=terminal, jump_target=values.get("jump-target"),
                states=values.get("connection-state", "").split(",") if values.get("connection-state") else [],
                entrypoint=chain == "forward", confidence=confidence, trace=self.trace(number, raw, line_end)))
        segments: list[Segment] = []
        for interface in interfaces.values():
            interface.vrf = None if interface_vrfs.get(interface.name) in {None, "main"} else interface_vrfs[interface.name]
            interface.segment_id = f"{device.id}-{slug(interface.name)}"
            segments.append(Segment(id=interface.segment_id, name=interface.name,
                type="vlan" if interface.vlan_id is not None else "interface", device=device.id,
                vlan_id=interface.vlan_id, networks=interface_networks(interface.addresses), vrf=interface.vrf))
            if interface.vlan_id in vlans:
                vlans[interface.vlan_id].subnets = interface_networks(interface.addresses)
        objects = [AddressObject(device=device.id, name=name if family == 4 else f"ipv6:{name}", values=values)
                   for (family, name), values in address_values.items()]
        for nat_rule in nat:
            nat_rule.semantics_version = 1
        return CanonicalConfig(device=device, interfaces=list(interfaces.values()), vlans=list(vlans.values()),
            segments=segments, routes=routes, policies=policies, nat=nat, address_objects=objects,
            unsupported=unsupported_lines)
