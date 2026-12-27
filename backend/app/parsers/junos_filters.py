"""Junos stateless inet/inet6 filters. Terms are evaluated in configuration order."""
from collections import defaultdict
import re

from ..models import Confidence, Interface, Policy, Trace
from ..policy_utils import SERVICE_PORTS


class JunosFilters:
    def __init__(self):
        self.bindings: dict[tuple[str, int, str], str] = {}
        self.terms: dict[tuple[int, str], dict[str, dict]] = defaultdict(dict)

    def read(self, line: str, trace: Trace) -> None:
        binding = re.fullmatch(r"set interfaces (\S+) unit (\S+) family (inet6?) filter (input|output) (\S+)", line)
        if binding:
            iface = f"{binding[1]}.{binding[2]}"
            family = 6 if binding[3] == "inet6" else 4
            self.bindings[iface, family, "in" if binding[4] == "input" else "out"] = binding[5]
            return
        match = re.fullmatch(r"set firewall (?:family (inet6?) )?filter (\S+) term (\S+) (.+)", line)
        if not match:
            return
        family = 6 if match[1] == "inet6" else 4
        term = self.terms[family, match[2]].setdefault(match[3], {"trace": trace, "unsupported": []})
        condition = match[4]
        if condition in {"then accept", "then discard", "then reject"}:
            term["action"] = "permit" if condition == "then accept" else "deny"
            term["trace"] = trace
            return
        field = re.fullmatch(r"from (source-address|destination-address|source-port|destination-port|protocol|next-header) (.+)", condition)
        if not field or field[2].endswith(" except"):
            term["unsupported"].append(condition)
            return
        values = field[2].strip("[] ").split()
        if field[1].endswith("-port") and any(v not in SERVICE_PORTS and not re.fullmatch(r"\d+(?:-\d+)?", v) for v in values):
            term["unsupported"].append(condition)
            return
        key = {"source-address": "src", "destination-address": "dst", "source-port": "src_ports",
               "destination-port": "dst_ports", "protocol": "protocol", "next-header": "protocol"}[field[1]]
        if key == "protocol":
            values = [{"6": "tcp", "17": "udp", "1": "icmp"}.get(v, v) for v in values]
        term.setdefault(key, []).extend(values)

    def policies(self, interfaces: dict[str, Interface]) -> list[Policy]:
        policies = []
        for (name, family, direction), acl in self.bindings.items():
            iface = interfaces.get(name)
            if not iface:
                continue
            target = iface.acl_in if direction == "in" else iface.acl_out
            target.append(acl)
            iface.acl_by_family.setdefault(family, {})[direction] = [acl]
            chain = f"inet{family}:{direction}:{name}:{acl}"
            for seq, (term, data) in enumerate(self.terms[family, acl].items(), 1):
                partial = data["unsupported"] or not data.get("action")
                policies.append(Policy(
                    id=f"{iface.device}:{chain}:{term}", device=iface.device, name=acl,
                    sequence=seq, ip_version=family, interface=name, direction=direction,
                    chain_id=chain, default_action="deny", action=data.get("action", "unknown"),
                    src_segments=[iface.segment_id] if direction == "in" and iface.segment_id else [],
                    dst_segments=[iface.segment_id] if direction == "out" and iface.segment_id else [],
                    src=data.get("src", ["any"]), dst=data.get("dst", ["any"]),
                    protocol=data.get("protocol", ["ip"]), src_ports=data.get("src_ports", ["any"]),
                    dst_ports=data.get("dst_ports", ["any"]), unsupported_matches=data["unsupported"],
                    confidence=Confidence.PARTIAL if partial else Confidence.EXACT, trace=data["trace"],
                ))
        return policies
