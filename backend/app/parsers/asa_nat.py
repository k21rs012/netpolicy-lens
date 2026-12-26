"""ASA 8.3+ and FTD running-config NAT, for single-ended IPv4 rules."""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict

from ..models import AddressObject, Interface, NATRule, ParserWarning, Segment, Trace
from ..policy_utils import SERVICE_PORTS
from .cisco_nat import add_public_segments


def _port(value: str) -> int:
    if value in SERVICE_PORTS:
        return SERVICE_PORTS[value]
    if not value.isdecimal() or len(value) > 5 or not 1 <= int(value) <= 65535:
        raise ValueError("静的PATのポートを特定できません")
    return int(value)


def _network(value: str, objects: dict[str, list[str]]) -> ipaddress.IPv4Network:
    values = objects.get(value, [value])
    if len(values) != 1:
        raise ValueError("NATのネットワークオブジェクトが一意に解決できません")
    try:
        return ipaddress.IPv4Network(values[0], strict=False)
    except ValueError:
        raise ValueError("NATのIPv4アドレスを確定できません") from None


def parse_asa_nat(device: str, parser_id: str, commands: list[tuple[str | None, Trace]],
                  interfaces: list[Interface], addresses: list[AddressObject], segments: list[Segment],
                  unsupported: list[ParserWarning]) -> list[NATRule]:
    objects = defaultdict(list)
    for obj in addresses:
        objects[obj.name].extend(obj.values)
    by_zone = {i.zone: i.name for i in interfaces if i.zone}
    ordered = []
    for obj, trace in commands:
        line = " ".join(trace.raw_config.split())
        rule = NATRule(device=device, name=obj or f"nat-{trace.line_start}", type="source",
                       ip_version=4, semantics_version=1, stage="source", trace=trace,
                       disabled="inactive" in line.split())
        # Manual NAT sections come before/after auto NAT. Section 2 sorts
        # static before dynamic and more specific real networks first.
        key = (1, trace.line_start)
        try:
            match = re.fullmatch(r"nat \(([^,]+),([^)]+)\) (.+)", line)
            if not match or match[1] not in by_zone or match[2] not in by_zone:
                raise ValueError("NATのnameifペアを解決できません")
            rule.in_interfaces = [by_zone[match[1]]]
            rule.out_interfaces = [by_zone[match[2]]]
            if match[1] == match[2]:
                raise ValueError("同一Interfaceに戻るNATには未対応です")
            if obj:
                spec = re.fullmatch(r"(static|dynamic) (\S+)(.*)", match[3])
                if not spec:
                    raise ValueError("object NATの変換条件は未対応です")
                kind, target, options = spec.groups()
                real = obj
            else:
                spec = re.fullmatch(r"(after-auto )?(?:\d+ )?source (static|dynamic) (\S+) (\S+)(.*)", match[3])
                if not spec:
                    raise ValueError("manual NATの変換条件は未対応です")
                after, kind, real, target, options = spec.groups()
                rule.name = f"manual-{real}-{match[1]}-{match[2]}"
                key = (3 if after else 1, trace.line_start)
            network = _network(real, objects)
            if obj:
                key = (2, kind == "dynamic", network.num_addresses, int(network.network_address), obj)
            rule.original_src = str(network.network_address) if network.num_addresses == 1 else str(network)
            if target == "interface":
                rule.translated_src = "interface:" + rule.out_interfaces[0]
            else:
                public = _network(target, objects)
                if public.num_addresses != 1:
                    raise ValueError("複数IPの変換先は未対応です")
                rule.translated_src = str(public.network_address)
            opts = [v for v in options.split() if v not in {"no-proxy-arp", "dns", "inactive"}]
            if opts:
                if not (obj and kind == "static" and len(opts) == 4 and opts[0] == "service"
                        and opts[1] in {"tcp", "udp"}):
                    raise ValueError("twice NATまたは追加条件は未対応です")
                rule.protocol = opts[1]
                rule.original_port, rule.translated_port = _port(opts[2]), _port(opts[3])
                rule.source_ports = [str(rule.original_port)]
            if kind == "static":
                if network.num_addresses != 1:
                    raise ValueError("静的NATは単一ホストに対応しています")
                rule.type = "static"
            elif target == "interface":
                rule.dynamic_port = True
            elif network.num_addresses > 1:
                rule.unsupported_matches.append("動的NATプールの割り当ては実セッション情報が必要です")
        except ValueError as exc:
            rule.type = "unsupported"
            rule.stage = "destination"
            rule.unsupported_matches.append(str(exc))
        if rule.unsupported_matches and not rule.disabled:
            unsupported.append(ParserWarning(device=device, line=trace.line_start, config=trace.raw_config,
                reason="unsupported NAT: " + " / ".join(rule.unsupported_matches), parser=parser_id))
        ordered.append((key, rule))
    rules = [rule for _, rule in sorted(ordered, key=lambda entry: entry[0])]
    for sequence, rule in enumerate(rules, 1):
        rule.sequence = sequence
    add_public_segments(device, rules, segments)
    return rules
