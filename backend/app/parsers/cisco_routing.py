"""Parse standalone IOS route and translation statements."""
import ipaddress
import re

from ..models import NATRule, Route, Trace


def parse_forwarding(line: str, device_id: str, trace: Trace) -> Route | NATRule | None:
    if match := re.fullmatch(r"(?:ip|ipv6) route(?: vrf (\S+))? (\S+/\d+) (.+)", line):
        vrf, destination, targets = match.groups()
        parts = targets.split()
        try:
            dest = str(ipaddress.ip_network(destination, strict=False))
        except ValueError:
            return None
        metric = int(parts[-1]) if len(parts) > 1 and parts[-1].isdigit() else None
        interface = hop = None
        for part in parts[:2]:
            try:
                ipaddress.ip_address(part)
                hop = part
            except ValueError:
                if part == parts[0]:
                    interface = part
        return Route(device=device_id, destination=dest, next_hop=hop, interface=interface,
                     metric=metric, vrf=vrf, trace=trace,
                     route_type="blackhole" if parts[0].lower() == "null0" else "unicast")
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
        return Route(device=device_id, destination=dest, next_hop=next_hop,
            interface=interface, metric=metric, vrf=vrf, trace=trace,
            route_type="blackhole" if (interface or "").lower() == "null0" else "unicast")
    if match := re.match(r"ip nat inside source static (tcp|udp) (\S+) (\d+) (\S+) (\d+)", line):
        return NATRule(device=device_id, name=f"static-{trace.line_start}", type="source",
            original_src=match.group(2), translated_src=match.group(4), protocol=match.group(1),
            original_port=int(match.group(3)), translated_port=int(match.group(5)), trace=trace)
    if match := re.match(r"ip nat inside source static (\S+) (\S+)", line):
        return NATRule(device=device_id, name=f"static-{trace.line_start}", type="source",
            original_src=match.group(1), translated_src=match.group(2), trace=trace)
    if match := re.match(r"ip nat inside source (?:list|route-map) (\S+) interface (\S+) overload", line):
        return NATRule(device=device_id, name=f"overload-{match.group(1)}", type="source",
            original_src=match.group(1), translated_src=f"interface:{match.group(2)}", trace=trace)
    return None
