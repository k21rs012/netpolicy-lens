from __future__ import annotations

from fastapi import APIRouter

from ..cisco_nat import IOS
from ..models import CanonicalConfig
from ..services.snapshots import configs

router = APIRouter()


def _nat_usage(config: CanonicalConfig) -> dict[str, dict[str, list[str]]]:
    """Suggest NAT endpoints in Path without turning a selector into a filter."""
    usage = {}
    if config.device.network_os in IOS:
        for rule in config.nat:
            if rule.disabled or rule.type != "source" or rule.semantics_version < 1:
                continue
            usage[rule.original_src] = {
                "inside": [i.segment_id for i in config.interfaces if i.segment_id and i.name in rule.in_interfaces],
                "outside": [i.segment_id for i in config.interfaces if i.segment_id and i.name in rule.out_interfaces],
            }
    return usage


@router.get("/api/policies")
def policies(snapshot_id: str | None = None, action: str | None = None, protocol: str | None = None, q: str | None = None):
    cfgs, resolved = configs(snapshot_id)
    items = []
    for config in cfgs:
        usage = _nat_usage(config)
        for policy in config.policies:
            if action and policy.action != action:
                continue
            if protocol and protocol.lower() not in policy.protocol:
                continue
            if q and q.lower() not in policy.model_dump_json().lower():
                continue
            item = policy.model_dump()
            if policy.ip_version == 4 and policy.name in usage:
                item["nat_usage"] = usage[policy.name]
            items.append(item)
    return {"snapshot_id": resolved, "items": items}
