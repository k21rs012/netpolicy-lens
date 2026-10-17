"""RTX descriptor bindings and deterministic static masquerade translations.

Unknown descriptor options remain explicit barriers, never silently guessed.
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict

from ..models import Interface, NATRule, ParserWarning
from .base import BaseConfigParser


def parse_nat(parser: BaseConfigParser, device: str, interfaces: dict[str, Interface]) -> tuple[list[NATRule], list[ParserWarning]]:
    descriptors = defaultdict(list)
    bindings = {}
    selected = {'pp': None, 'tunnel': None}
    warnings = []
    global_reasons = []
    for number, raw in enumerate(parser.lines, 1):
        line = raw.strip()
        if match := re.fullmatch(r'(pp|tunnel) select (\S+)', line):
            selected[match[1]] = match[2]
        elif match := re.fullmatch(r'ip (\S+) nat descriptor (.+)', line):
            interface = match[1]
            if interface in selected:
                interface += selected[interface] or '-unselected'
            bindings[interface] = (match[2].split(), number, raw)
        elif line.startswith('nat descriptor '):
            tokens = line.split()[2:]
            # The first numeric token identifies the descriptor for all supported forms.
            index = next((i for i, token in enumerate(tokens) if token.isdigit()), None)
            if index is not None and tokens[0] in {'type', 'address', 'masquerade', 'static', 'timer'}:
                descriptors[tokens[index]].append((tokens[:index], tokens[index + 1:], number, raw))
            else:
                global_reasons.append(f'未対応のNAT共通設定: {line}')
                warnings.append(ParserWarning(device=device, line=number, config=line,
                    reason='NAT descriptorの適用範囲を識別できません', parser=parser.parser_id))

    rules = []
    for interface, (ids, bind_line, bind_raw) in bindings.items():
        for descriptor in ids:
            statements = descriptors[descriptor]
            kind, outer, inner = 'none', 'ipcp', 'auto'
            static = {}
            incoming = ['reject']
            reasons = list(global_reasons)
            if len(ids) != 1:
                reasons.append('複数NAT descriptorの連続適用は未対応です')
            for command, args, number, raw in statements:
                if command == ['type'] and len(args) == 1:
                    kind = args[0]
                elif command == ['address', 'outer'] and args:
                    outer = ' '.join(args)
                elif command == ['address', 'inner'] and args:
                    inner = ' '.join(args)
                elif command == ['masquerade', 'static'] and len(args) >= 3:
                    static[args[0]] = (args[1:], number, raw)
                elif command == ['masquerade', 'incoming'] and args:
                    incoming = args
                else:
                    reasons.append(f'未対応のNAT設定: {raw.strip()}')
                    warnings.append(ParserWarning(device=device, line=number, config=raw.strip(),
                        reason='NAT条件を確定できません', parser=parser.parser_id))
            if not statements:
                reasons.append('参照先のNAT descriptorが未定義です')
            elif kind == 'none':
                continue
            elif kind != 'masquerade':
                reasons.append(f'NAT descriptor type {kind} は未対応です')

            # An omitted outer address is IPCP, not the interface's fixed address.
            if outer == 'primary' and not interface.startswith(('pp', 'tunnel')):
                addresses = []
                for value in interfaces.get(interface).addresses if interface in interfaces else []:
                    try:
                        address = ipaddress.ip_interface(value)
                        if address.version == 4:
                            addresses.append(str(address.ip))
                    except ValueError:
                        pass
                public = addresses[0] if len(addresses) == 1 else 'unknown-primary'
                if len(addresses) != 1:
                    reasons.append('NAT外側primaryのIPv4アドレスを確定できません')
            else:
                try:
                    public = str(ipaddress.IPv4Address(outer))
                except ValueError:
                    public = 'unknown-outer'
                    reasons.append(f'NAT外側アドレス {outer} はconfigだけでは確定できません')
            try:
                internal = 'any' if inner == 'auto' else str(ipaddress.IPv4Address(inner))
            except ValueError:
                internal = 'any'
                reasons.append('NAT内側アドレス範囲・リストは未対応です')

            common = dict(device=device, semantics_version=1, ip_version=4)
            base = f'descriptor-{descriptor}@{interface}'
            def rule(stage, suffix, number=bind_line, raw=bind_raw, **values):
                return NATRule(**common, name=base + suffix, type=stage,
                    in_interfaces=[interface] if stage == 'destination' else [],
                    out_interfaces=[interface] if stage == 'source' else [],
                    trace=parser.trace(number, raw), **values)

            if reasons:
                # Bind barriers to the actual interface; do not stop unrelated LAN traffic.
                for stage in ('destination', 'source'):
                    rules.append(rule(stage, '-unresolved', unsupported_matches=list(dict.fromkeys(reasons))))
                continue

            destinations, sources = [], []
            for entry_id, (args, number, raw) in sorted(static.items(), key=lambda item: int(item[0]) if item[0].isdigit() else 0):
                host, protocol, *ports = args
                try:
                    host = str(ipaddress.IPv4Address(host))
                    if protocol not in {'tcp', 'udp'} or len(ports) != 1:
                        raise ValueError()
                    pair = ports[0].split('=')
                    if len(pair) not in (1, 2) or not all(p.isdigit() and 0 <= int(p) <= 65535 for p in pair):
                        raise ValueError()
                    external_port, internal_port = int(pair[0]), int(pair[-1])
                except ValueError:
                    reasons.append(f'静的IPマスカレードのprotocol・port範囲等は未対応です: {raw.strip()}')
                    continue
                destinations.append(rule('destination', f'-static-{entry_id}', number, raw,
                    original_dst=public, translated_dst=host, protocol=protocol,
                    original_port=external_port, destination_ports=[str(external_port)], translated_port=internal_port))
                sources.append(rule('source', f'-static-{entry_id}-reverse', number, raw,
                    original_src=host, translated_src=public, protocol=protocol,
                    source_ports=[str(internal_port)], translated_port=external_port))
            if inner != 'auto' and static:
                reasons.append('明示的な内側アドレス制限と静的IPマスカレードの併用は未対応です')
            # Conflicting binds must not silently select a host/port.
            if len({(r.protocol, r.original_port) for r in destinations}) != len(destinations):
                reasons.append('静的IPマスカレードの外側portが重複しています')
            if len({(r.original_src, r.protocol, tuple(r.source_ports)) for r in sources}) != len(sources):
                reasons.append('静的IPマスカレードの内側portが重複しています')
            if reasons:
                for stage in ('destination', 'source'):
                    rules.append(rule(stage, '-unresolved', unsupported_matches=reasons))
                continue
            rules.extend(destinations)
            # Non-matching incoming packets need RTX local/session handling;
            # keep them PARTIAL until RTX local services and incoming actions are modeled.
            rules.append(rule('destination', '-incoming', original_dst=public,
                unsupported_matches=[f'静的IPマスカレード非一致時のincoming {" ".join(incoming)}・機器自身宛ての判定は未対応です']))
            rules.extend(sources)
            rules.append(rule('source', '-masquerade', original_src=internal,
                translated_src=public, dynamic_port=True))
    return rules, warnings
