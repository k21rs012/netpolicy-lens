"""Parse standalone IOS route and translation statements."""
import re

from ..models import NATRule, Route, Trace
from .static_routes import parse_static_route


def parse_forwarding(line: str, device_id: str, trace: Trace) -> Route | NATRule | None:
    if line.startswith(("ip route ", "ipv6 route ")):
        return parse_static_route(line, device_id, trace)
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
