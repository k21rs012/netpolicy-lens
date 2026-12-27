from __future__ import annotations

from typing import Literal

from .models import Interface, Policy, ServiceMatch


DEFINITION_ONLY_NETWORK_OSES = {
    "ios", "ios-xe", "nx-os", "asa", "ftd", "aos-cx", "eos", "alliedware-plus",
    "rtx", "exos", "voss",
}

SERVICE_PORTS = {
    "http": 80,
    "www": 80, "telnet": 23, "snmp": 161, "snmptrap": 162, "ntp": 123,
    "bootps": 67, "bootpc": 68, "ftp": 21, "ftp-data": 20, "smtp": 25,
    "tftp": 69, "bgp": 179, "syslog": 514, "pop3": 110, "imap": 143,
    "https": 443,
    "ssh": 22,
    "domain": 53,
    "dns": 53,
}


Coverage = Literal["NONE", "FULL", "PARTIAL"]


def interface_scope(interfaces: list[Interface]) -> dict[str, list[set[str]]]:
    """Preserve individual members when a segment represents a zone."""
    members: dict[str, list[set[str]]] = {}
    for iface in interfaces:
        if iface.segment_id and not iface.disabled:
            names = {iface.name}
            if iface.zone:
                names.add(iface.zone)
            members.setdefault(iface.segment_id, []).append(names)
    return members


def interface_coverage(policy: Policy, ingress: str, egress: str,
                       members: dict[str, list[set[str]]]) -> Coverage:
    """An interface condition can cover none, some or all members of a segment."""
    partial = False
    filters = [(policy.in_interfaces, ingress), (policy.out_interfaces, egress)]
    # A binding without a segment ID can still name a concrete port/VLAN.
    if policy.interface:
        if policy.direction == "in" and not policy.src_segments:
            filters.append(([policy.interface], ingress))
        if policy.direction == "out" and not policy.dst_segments:
            filters.append(([policy.interface], egress))
    for conditions, segment in filters:
        if not conditions:
            continue
        if conditions == [""]:
            return "NONE"  # RouterOS explicitly empty list
        names = members.get(segment)
        if not names:
            partial = True
            continue
        negate = all(value.startswith("!") for value in conditions)
        targets = {value[1:] if negate else value for value in conditions}
        matched = sum(bool(targets.intersection(aliases)) != negate for aliases in names)
        if not matched:
            return "NONE"
        if matched < len(names):
            partial = True
    return "PARTIAL" if partial else "FULL"


def condition_note(policy: Policy) -> str:
    for condition in policy.unsupported_matches:
        if condition.startswith("App-ID"):
            return condition
        if "interface" in condition:
            return "適用インターフェースを特定できません"
    return ""


def policy_chain_key(policy: Policy) -> tuple[str, ...]:
    """Return the stable chain identity shared by Matrix and Path Trace."""
    if policy.chain_id:
        return policy.device, policy.chain_id
    if policy.direction == "zone":
        return policy.device, "zone", policy.from_zone or "", policy.to_zone or ""
    if policy.direction in {"forward", "global"}:
        return policy.device, policy.direction
    return policy.device, policy.direction, policy.interface or "", policy.name


def policy_order(policy: Policy) -> int:
    return policy.order if policy.order is not None else policy.sequence


def service_fields(services: list[ServiceMatch]) -> dict:
    """Keep the flattened fields for clients, but match each alternative separately."""
    if not services:
        services = [ServiceMatch(protocol="any", unresolved="empty service group")]
    return dict(services=services,
                protocol=list(dict.fromkeys(s.protocol for s in services)),
                src_ports=list(dict.fromkeys(v for s in services for v in s.src_ports)),
                dst_ports=list(dict.fromkeys(v for s in services for v in s.dst_ports)))


def services_for(policy: Policy):
    if policy.services:
        yield from policy.services
    else:
        for protocol in policy.protocol:
            yield ServiceMatch(protocol=protocol, src_ports=policy.src_ports, dst_ports=policy.dst_ports)


def service_labels(policy: Policy) -> list[str]:
    labels: list[str] = []
    for service in services_for(policy):
        if service.unresolved:
            labels.append(f"未解決({service.unresolved})")
            continue
        protocol = service.protocol
        for port in service.dst_ports:
            if protocol in ("ip", "any", "*") and port in ("any", "*"):
                labels.append("ANY")
            elif port in ("any", "*"):
                labels.append(f"{protocol.upper()}/type:{policy.icmp_type}" if policy.icmp_type is not None else protocol.upper())
            else:
                labels.append(f"{protocol.upper()}/{port}")
    labels = list(dict.fromkeys(labels))
    return ["除外(" + ", ".join(labels) + ")"] if policy.service_negate else labels


def port_matches(values: list[str], port: int | None) -> bool:
    if port is None or any(value.lower() in ("any", "*") for value in values):
        return True
    if len(values) == 1 and values[0].startswith("!"):
        return not port_matches(values[0][1:].split(","), port)
    for raw in values:
        value = raw.lower().removeprefix("eq ").strip()
        if value in SERVICE_PORTS and SERVICE_PORTS[value] == port:
            return True
        if value.isdigit() and int(value) == port:
            return True
        if value.startswith("lt ") and value[3:].isdigit() and port < int(value[3:]):
            return True
        if value.startswith("gt ") and value[3:].isdigit() and port > int(value[3:]):
            return True
        if value.startswith("neq ") and value[4:].strip().isdigit() and port != int(value[4:].strip()):
            return True
        if value.startswith("range "):
            value = value.removeprefix("range ")
        if "-" in value:
            bounds = value.split("-")
            if len(bounds) == 2 and all(bound.isdigit() for bound in bounds):
                if int(bounds[0]) <= port <= int(bounds[1]):
                    return True
    return False


def service_coverage(policy: Policy, protocol: str, port: int | None,
                     source_port: int | None, icmp_type: int | None) -> str:
    if policy.icmp_type is not None and icmp_type is not None and policy.icmp_type != icmp_type:
        return "NONE"
    result = "NONE"
    for service in services_for(policy):
        if service.unresolved:
            result = "PARTIAL"
            continue
        if service.protocol.lower() not in {"ip", "any", "*", protocol.lower()}:
            continue
        if not port_matches(service.src_ports, source_port) or not port_matches(service.dst_ports, port):
            continue
        if ((source_port is None and not {"any", "*"}.intersection(service.src_ports))
                or (port is None and not {"any", "*"}.intersection(service.dst_ports))
                or (policy.icmp_type is not None and icmp_type is None)):
            result = "PARTIAL"
            continue
        result = "FULL"
        break
    if policy.service_negate:
        return {"NONE": "FULL", "FULL": "NONE", "PARTIAL": "PARTIAL"}[result]
    return result


def packet_matches(
    policy: Policy,
    protocol: str,
    port: int | None,
    source_port: int | None = None,
    icmp_type: int | None = None,
) -> bool:
    return service_coverage(policy, protocol, port, source_port, icmp_type) != "NONE"
