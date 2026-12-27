"""Keep IDs unambiguous within a snapshot without modifying customer configs."""
from collections import Counter
from uuid import NAMESPACE_URL, uuid5

from .models import CanonicalConfig


def _rename(config: CanonicalConfig, device_id: str) -> None:
    old = config.device.id
    segments = {s.id: device_id + s.id.removeprefix(old) for s in config.segments}
    policies = {p.id: device_id + p.id.removeprefix(old) for p in config.policies}
    config.device.id = device_id
    for collection in (config.interfaces, config.vlans, config.routes, config.zones, config.segments,
                       config.policies, config.nat, config.address_objects, config.service_objects,
                       config.warnings, config.unsupported):
        for item in collection:
            item.device = device_id
    for item in (*config.interfaces, *config.zones):
        if item.segment_id:
            item.segment_id = segments.get(item.segment_id, device_id + item.segment_id.removeprefix(old))
    for segment in config.segments:
        segment.id = segments[segment.id]
    for policy in config.policies:
        policy.id = policies[policy.id]
        policy.src_segments = [segments.get(s, s) for s in policy.src_segments]
        policy.dst_segments = [segments.get(s, s) for s in policy.dst_segments]
    for rule in config.nat:
        if rule.policy_id:
            rule.policy_id = policies.get(rule.policy_id, rule.policy_id)


def scope_devices(items: list[tuple[str, CanonicalConfig]]) -> None:
    """Scope only collisions. Prefer site/hostname over a mutable upload filename."""
    ids = Counter(cfg.device.id for _, cfg in items)
    segments = Counter(seg.id for _, cfg in items for seg in cfg.segments)
    identities = Counter((cfg.device.site, cfg.device.hostname) for _, cfg in items)
    used = set(ids)
    for filename, cfg in items:
        device = cfg.device
        if device.id and ids[device.id] == 1 and not any(segments[s.id] > 1 for s in cfg.segments):
            continue
        identity = (device.site, device.hostname)
        key = (*identity, filename if identities[identity] > 1 else None)
        prefix = device.id or "device"
        candidate = f"{prefix}--{uuid5(NAMESPACE_URL, repr(key)).hex[:12]}"
        suffix = 1
        while candidate in used:
            suffix += 1
            candidate = f"{prefix}--{uuid5(NAMESPACE_URL, repr(key)).hex[:12]}-{suffix}"
        used.add(candidate)
        _rename(cfg, candidate)
