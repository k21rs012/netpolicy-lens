"""Expand named service groups without separating protocol and port constraints."""
from ..models import ServiceMatch


def service(protocol: str, destination: str = "any", source: str = "any") -> ServiceMatch:
    return ServiceMatch(protocol=protocol, src_ports=source.split(","), dst_ports=destination.split(","))


def resolve_services(names: list[str], definitions: dict[str, list[ServiceMatch]],
                     groups: dict[str, list[str]]) -> list[ServiceMatch]:
    result = []
    expanded = set()

    def visit(name: str, stack: set[str]) -> None:
        if name in stack or len(stack) >= 64:
            result.append(ServiceMatch(protocol="any", unresolved=name))
        elif name not in expanded:
            if groups.get(name):
                result.extend(definitions.get(name, []))
                for child in groups[name]:
                    visit(child, stack | {name})
            elif definitions.get(name):
                result.extend(definitions[name])
            else:
                result.append(ServiceMatch(protocol="any", unresolved=name))
            expanded.add(name)

    for name in names:
        visit(name, set())
    return result
