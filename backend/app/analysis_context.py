"""Request-scoped immutable topology views, reused across matrix cells/ranges."""
from .models import CanonicalConfig, Segment
from .networks import IPNetwork, segment_networks
from .path_topology import PathTopology
from .topology_graph import build_topology_model


class AnalysisContext:
    def __init__(self, configs: list[CanonicalConfig]):
        self.topology = build_topology_model(configs)
        self.segments = {s.id: s for c in configs for s in c.segments}
        self.devices = {c.device.id: c for c in configs}
        self.configs = configs
        self.has_nat = any(not rule.disabled for cfg in configs for rule in cfg.nat)
        self._networks: dict[str, list[IPNetwork]] = {}
        self.graphs: dict[int | None, PathTopology] = {}

    def networks(self, segment: Segment) -> list[IPNetwork]:
        """Only parse selected endpoints, once per request."""
        if segment.id not in self._networks:
            self._networks[segment.id] = segment_networks(segment)
        return self._networks[segment.id]

    def graph(self, family: int | None) -> PathTopology:
        if family not in self.graphs:
            self.graphs[family] = PathTopology(self.configs, self.topology, family)
        return self.graphs[family]
