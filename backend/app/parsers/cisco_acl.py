"""IOS ACL parsing, sequence diagnostics and family-aware bindings."""
import re
from collections import Counter

from ..models import Confidence, Interface, ParserWarning, Policy
from ..policy_utils import SERVICE_PORTS
from .base import BaseConfigParser
from .common import wildcard_to_network


def _acl_address(tokens: list[str], pos: int) -> tuple[str, int]:
    if pos >= len(tokens) or tokens[pos] == "host" and pos + 1 == len(tokens):
        raise ValueError("ACLのアドレスが不足しています")
    if tokens[pos] == "any":
        return "any", pos + 1
    if tokens[pos] == "host" and pos + 1 < len(tokens):
        value = tokens[pos + 1]
        return f"{value}/128" if ":" in value else f"{value}/32", pos + 2
    if pos + 1 < len(tokens) and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", tokens[pos + 1]):
        try:
            return wildcard_to_network(tokens[pos], tokens[pos + 1]), pos + 2
        except ValueError as exc:
            raise ValueError("ACLのワイルドカードマスクが不正です") from exc
    return tokens[pos], pos + 1


def _acl_ports(tokens: list[str], pos: int, *, source: bool = False) -> tuple[list[str], int]:
    if pos >= len(tokens) or tokens[pos] not in {"eq", "neq", "range", "lt", "gt"}:
        return ["any"], pos
    op = tokens[pos]
    pos += 1
    values = []
    while pos < len(tokens):
        token = tokens[pos].lower()
        if token in SERVICE_PORTS:
            value = SERVICE_PORTS[token]
        elif token.isdecimal() and len(token) <= 5 and int(token) <= 65535:
            value = int(token)
        else:
            break
        values.append(value)
        pos += 1
        if op != "eq" and len(values) == (2 if op == "range" else 1):
            break
    if op == "eq" and pos < len(tokens):
        following = tokens[pos]
        if source:
            valid_next = following in {"any", "host"} or "." in following or ":" in following
        else:
            valid_next = following in {"log", "log-input", "established", "time-range", "dscp", "precedence"}
        if not valid_next:
            raise ValueError("ACLのポート一覧を解釈できません")
    if not values or (op == "range" and (len(values) != 2 or values[0] > values[1])):
        raise ValueError(f"ACLのポート指定を解釈できません ({op})")
    if op == "eq":
        return [f"eq {v}" if source else str(v) for v in values], pos
    return [f"{op} {'-'.join(map(str, values))}"], pos


def parse_acl_rule(parser: BaseConfigParser, device: str, acl: str, line: str, number: int, previous: int,
                    standard: bool = False) -> Policy | None:
    tokens = line.split(); pos = 0
    sequence = previous + 10
    if tokens and tokens[0].isdigit(): sequence = int(tokens[0]); pos += 1
    if pos >= len(tokens) or tokens[pos] not in ("permit", "deny"): return None
    action = tokens[pos]; pos += 1
    policy = Policy(id=f"{device}:{acl}:{sequence}", device=device, name=acl,
                    sequence=sequence, action=action, trace=parser.trace(number, line))
    try:
        if not standard:
            if pos >= len(tokens):
                raise ValueError("ACLのプロトコルが不足しています")
            protocol = tokens[pos]
            policy.protocol = [{"1": "icmp", "6": "tcp", "17": "udp", "47": "gre", "50": "esp",
                                "51": "ah", "89": "ospf", "132": "sctp"}.get(protocol, protocol)]
            if protocol in {"object-group", "object"}:
                policy.protocol = ["ip"]
                raise ValueError("ACLのプロトコルオブジェクトは未対応です")
            pos += 1
        src, pos = _acl_address(tokens, pos)
        policy.src = [src]
        if not standard:
            policy.src_ports, pos = _acl_ports(tokens, pos, source=True)
            dst, pos = _acl_address(tokens, pos)
            policy.dst = [dst]
            policy.dst_ports, pos = _acl_ports(tokens, pos)
    except ValueError as exc:
        # Keep the rule in order so a later permit cannot mask an incomplete deny.
        policy.confidence = Confidence.PARTIAL
        policy.unsupported_matches.append(str(exc))
        return policy
    remaining = [token for token in tokens[pos:] if token not in {"log", "log-input"}]
    policy.states = ["established"] if "established" in remaining else []
    if any(token != "established" for token in remaining):
        policy.confidence = Confidence.PARTIAL
    return policy


def check_sequences(policies: list[Policy], warnings: list[ParserWarning], parser_id: str) -> None:
    counts = Counter((p.name, p.ip_version, p.sequence) for p in policies)
    ambiguous = {(p.name, p.ip_version) for p in policies if counts[p.name, p.ip_version, p.sequence] > 1}
    id_counts = Counter(p.id for p in policies)
    for policy in policies:
        if policy.unsupported_matches:
            warnings.append(ParserWarning(device=policy.device, line=policy.trace.line_start,
                config=policy.trace.raw_config, reason=policy.unsupported_matches[0], parser=parser_id))
        if id_counts[policy.id] > 1:
            policy.id += f":line-{policy.trace.line_start}"
        if (policy.name, policy.ip_version) in ambiguous:
            policy.confidence = Confidence.PARTIAL
            policy.order = policy.trace.line_start
            policy.unsupported_matches.append("ACL番号が重複し、適用順序を確定できません")
            if counts[policy.name, policy.ip_version, policy.sequence] > 1:
                warnings.append(ParserWarning(device=policy.device, line=policy.trace.line_start,
                    config=policy.trace.raw_config, reason=f"ACL {policy.name} の番号 {policy.sequence} が重複しています。適用順序は未確定です",
                    parser=parser_id))


def bind_acls(policies: list[Policy], interfaces: list[Interface]) -> list[Policy]:
    bound_policies: list[Policy] = []
    for policy in policies:
        matches = [(iface, direction) for iface in interfaces
                   for direction, names in iface.acl_by_family.get(policy.ip_version, {}).items()
                   if policy.name in names]
        if not matches: bound_policies.append(policy); continue
        for iface, direction in matches:
            interface, segment_id = iface.name, iface.segment_id
            item = policy.model_copy(deep=True)
            item.interface, item.direction = interface, direction
            item.chain_id = f"{direction}:{interface}:{item.name}"
            if item.ip_version == 6:
                item.chain_id = "ipv6:" + item.chain_id
            if len(matches) > 1: item.id = f"{policy.id}:{direction}:{interface}"
            if segment_id and direction == "in": item.src_segments = [segment_id]
            if segment_id and direction == "out": item.dst_segments = [segment_id]
            bound_policies.append(item)
    return bound_policies
