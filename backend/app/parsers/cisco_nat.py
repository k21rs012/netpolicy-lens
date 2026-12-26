"""Classic IOS IPv4 inside-source NAT. Keep one canonical rule per command.

The forward direction is stored once. Static mappings are also looked up by
their global endpoint before routing traffic received on an outside interface.
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict

from ..models import Interface, NATRule, ParserWarning, Policy, Segment, Trace
from .common import slug


def _target(value: str, interface: str | None) -> str:
    if interface:
        return "interface:" + value
    return str(ipaddress.IPv4Address(value))


def _static(body: str, rule: NATRule) -> None:
    rule.type = "static"
    rule.name = f"static-{rule.trace.line_start}"
    match = re.fullmatch(
        r"(?:(tcp|udp) )?(\S+)(?: (\d+))? (interface )?(\S+)(?: (\d+))?((?: .*)?)", body)
    if not match:
        raise ValueError("static NATのアドレスまたはポートが不足しています")
    protocol, local, local_port, interface, public, public_port, options = match.groups()
    if protocol:
        if not all(v and len(v) <= 5 and 1 <= int(v) <= 65535 for v in (local_port, public_port)):
            raise ValueError("static PATのポートを特定できません")
        rule.protocol = protocol
        rule.source_ports = [local_port]
        rule.original_port = int(local_port)
        rule.translated_port = int(public_port)
    elif local_port or public_port:
        raise ValueError("プロトコル未指定のポート変換です")
    rule.original_src = str(ipaddress.IPv4Address(local))
    rule.translated_src = _target(public, interface)
    if set(options.split()) - {"extendable", "no-alias", "no-payload"}:
        rule.unsupported_matches.append("static NATの追加条件は未対応です: " + options.strip())


def _pool(body: str) -> str:
    match = re.fullmatch(r"(\S+) (\S+) (?:netmask (\S+)|prefix-length (\d+))", body)
    if not match:
        raise ValueError("NAT poolの指定または追加条件は未対応です")
    start, end, mask, prefix = match.groups()
    first = ipaddress.IPv4Address(start)
    last = ipaddress.IPv4Address(end)
    network = ipaddress.IPv4Network(f"{first}/{mask or prefix}", strict=False)
    if last not in network or last < first:
        raise ValueError("NAT poolのアドレス範囲が不正です")
    return str(first) if first == last else f"{first}-{last}"


def _dynamic(body: str, rule: NATRule, pools: dict[str, list[str]], acls: set[str]) -> None:
    match = re.fullmatch(r"(list|route-map) (\S+) (interface|pool) (\S+)(.*)", body)
    if not match:
        raise ValueError("inside sourceの指定は未対応です")
    kind, name, mode, target, extra = match.groups()
    rule.dynamic_port = "overload" in extra.split()
    rule.name = f"{'overload' if rule.dynamic_port else 'dynamic'}-{name}"
    rule.original_src = name
    if kind == "route-map":
        rule.type = "unsupported"
        rule.unsupported_matches.append("NAT route-mapの条件は未対応です")
    elif name not in acls:
        rule.unsupported_matches.append(f"NAT用のIPv4 ACL {name} が未定義です")
    if extra.strip() not in {"", "overload"}:
        rule.unsupported_matches.append("動的NATの追加条件は未対応です: " + extra.strip())
    if mode == "interface":
        rule.translated_src = "interface:" + target
        if not rule.dynamic_port:
            rule.unsupported_matches.append("overloadなしのinterface指定は未対応です")
    else:
        rule.translated_src = "pool:" + target
        if len(pools.get(target, [])) != 1:
            rule.unsupported_matches.append(f"NAT pool {target} を一意に特定できません")
        else:
            address = _pool(pools[target][0])
            rule.translated_src = address
            if "-" in address:
                rule.unsupported_matches.append(f"NAT pool {target} の割り当て先は実セッション情報が必要です")


def parse_ios_nat(device: str, parser_id: str, statements: list[Trace], roles: dict[str, set[str]],
                  policies: list[Policy], interfaces: list[Interface], segments: list[Segment],
                  warnings: list[ParserWarning], unsupported: list[ParserWarning]) -> list[NATRule]:
    inside, outside = sorted(roles["inside"]), sorted(roles["outside"])
    pools: dict[str, list[str]] = defaultdict(list)
    rules: list[NATRule] = []
    acls = {p.name for p in policies if p.ip_version == 4}
    commands = [(" ".join(t.raw_config.split()), t) for t in statements]
    for line, _ in commands:
        if pool := re.fullmatch(r"ip nat pool (\S+) (.+)", line):
            pools[pool[1]].append(pool[2])

    for line, trace in commands:
        if line.startswith(("ip nat pool ", "ip nat translation ", "ip nat service ", "ip nat log ")):
            continue
        rule = NATRule(device=device, name=f"nat-{trace.line_start}", type="source", stage="source",
                       ip_version=4, semantics_version=1, trace=trace,
                       in_interfaces=inside, out_interfaces=outside)
        try:
            if line.startswith("ip nat inside source static "):
                _static(line.removeprefix("ip nat inside source static "), rule)
            elif line.startswith("ip nat inside source "):
                _dynamic(line.removeprefix("ip nat inside source "), rule, pools, acls)
            else:
                # Direction is not known. Preserve a barrier even when this is
                # the only statement, so traversal cannot silently bypass it.
                rule.stage = "destination"
                raise ValueError("この形式のNATは未対応です")
        except ValueError as exc:
            if rule.type == "static":
                rule.stage = "destination"
            rule.type = "unsupported"
            rule.unsupported_matches.append(str(exc))
        if not inside or not outside:
            rule.unsupported_matches.append("ip nat inside / outside の適用先が不足しています")
        if roles["inside"] & roles["outside"]:
            rule.stage = "destination"
            rule.unsupported_matches.append("同じInterfaceにinsideとoutsideの両方が指定されています")
        if rule.translated_src and rule.translated_src.startswith("interface:"):
            name = rule.translated_src.split(":", 1)[1]
            if not any(i.name == name for i in interfaces):
                rule.unsupported_matches.append(f"NAT変換先Interface {name} が見つかりません")
        if rule.unsupported_matches:
            problems = " / ".join(rule.unsupported_matches)
            target = unsupported if rule.type == "unsupported" else warnings
            target.append(ParserWarning(device=device, line=trace.line_start, config=trace.raw_config,
                reason=("unsupported NAT: " if target is unsupported else "") + problems, parser=parser_id))
        rules.append(rule)

    add_public_segments(device, rules, segments)
    return rules


def add_public_segments(device: str, rules: list[NATRule], segments: list[Segment]) -> None:
    # A routed public address may be outside every configured subnet. Expose
    # it as a query endpoint without inventing a physical interface or route.
    networks = [ipaddress.ip_network(n) for s in segments for n in s.networks]
    added = set()
    for rule in rules:
        if rule.disabled or rule.type != "static" or rule.unsupported_matches or not rule.translated_src:
            continue
        if rule.translated_src.startswith("interface:"):
            continue
        address = ipaddress.IPv4Address(rule.translated_src)
        if address in added or any(address in n for n in networks):
            continue
        added.add(address)
        segments.append(Segment(id=f"{device}-nat-{slug(str(address))}", name=f"NAT · {address}",
                                type="logical", device=device, networks=[f"{address}/32"]))
