from ..models import NATRule
from .base import BaseConfigParser


def build_nat_rules(parser: BaseConfigParser, device_id: str, nat_data, nat_lines,
                    nat_unknown, interface_groups) -> list[NATRule]:
    nat_rules: list[NATRule] = []
    for (kind, sequence), data in nat_data.items():
        lines = nat_lines[(kind, sequence)]
        translation = data.get("translation address")
        source_port = data.get("source port", "")
        destination_port = data.get("destination port", "")
        inbound = data.get("inbound-interface name")
        outbound = data.get("outbound-interface name")
        inbound_group = data.get("inbound-interface group", "")
        outbound_group = data.get("outbound-interface group", "")
        address_hint = " ".join(filter(None, (data.get("source address"), data.get("destination address"))))
        nat_rules.append(NATRule(
            device=device_id, semantics_version=1, name=f"{kind}-{sequence}",
            type="exclude" if data.get("exclude") else kind, stage=kind,
            dynamic_port=kind == "source",
            unsupported_matches=[*nat_unknown[(kind, sequence)],
                *([f"unresolved interface-group {inbound_group}"] if inbound_group and inbound_group not in interface_groups else []),
                *([f"unresolved interface-group {outbound_group}"] if outbound_group and outbound_group not in interface_groups else []),
                *(["unsupported translation port range"] if data.get("translation port") and not data["translation port"].isdigit() else [])],
            original_src=data.get("source address", "any"),
            original_dst=data.get("destination address", "any"),
            translated_src=translation if kind == "source" else None,
            translated_dst=translation if kind == "destination" else None,
            protocol=data.get("protocol", "any"),
            original_port=int(destination_port) if destination_port.isdigit() else None,
            translated_port=int(data["translation port"]) if data.get("translation port", "").isdigit() else None,
            sequence=sequence, source_ports=[source_port] if source_port else [],
            destination_ports=[destination_port] if destination_port else [],
            in_interfaces=interface_groups.get(inbound_group, []) or ([inbound] if inbound else []),
            out_interfaces=interface_groups.get(outbound_group, []) or ([outbound] if outbound else []),
            disabled=bool(data.get("disable")), ip_version=6 if ":" in address_hint else 4,
            trace=parser.trace(lines[0][0], "\n".join(item[1] for item in lines), lines[-1][0]),
        ))

    return nat_rules
