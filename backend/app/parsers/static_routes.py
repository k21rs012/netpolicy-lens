"""Static routes in IOS-style router and switch configurations."""
import ipaddress

from ..models import Route, Trace


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_static_route(line: str, device_id: str, trace: Trace) -> Route | None:
    """Read the prefix, forwarding target and preference without treating tags as distances."""
    family, _, *parts = line.split()
    vrf = None
    if len(parts) >= 2 and parts[0] == "vrf":
        vrf = parts[1]
        parts = parts[2:]
    if len(parts) < 2:
        return None
    prefix, *parts = parts
    if "/" not in prefix and family == "ip" and _is_address(parts[0]):
        mask = parts[0]
        try:
            prefix = str(ipaddress.IPv4Network(f"{prefix}/{mask}", strict=False))
            if len(parts) == 1:
                return None
            parts = parts[1:]
        except ValueError:
            # A bare host can also be followed directly by a next hop.
            pass
    try:
        destination = ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        return None
    if destination.version != (6 if family == "ipv6" else 4):
        return None

    target, *options = parts
    discard = target.lower() in {"null0", "nullroute"}
    interface = next_hop = None
    if _is_address(target):
        next_hop = target
    elif not discard:
        interface = target
        if options and _is_address(options[0]):
            next_hop = options.pop(0)
    if options[:1] == ["distance"]:
        options = options[1:]
    distance = int(options[0]) if options and options[0].isdecimal() and len(options[0]) <= 3 else None
    return Route(device=device_id, destination=str(destination), vrf=vrf, metric=distance,
                 interface=interface, next_hop=next_hop,
                 route_type="blackhole" if discard else "unicast", trace=trace)
