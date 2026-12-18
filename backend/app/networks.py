"""Segment address parsing. Unknown policy objects are handled separately."""
import ipaddress

from .models import Segment

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def segment_networks(segment: Segment) -> list[IPNetwork]:
    networks = []
    for raw in segment.networks:
        try:
            networks.append(ipaddress.ip_network(raw, strict=False))
        except ValueError:
            continue
    return networks


def versions(segment: Segment) -> set[int]:
    return {net.version for net in segment_networks(segment)}
