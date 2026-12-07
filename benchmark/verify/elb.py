"""Read-only Classic ELB ground-truth verification functions."""
from __future__ import annotations

from typing import Any


def _extract_elb_name(target: dict[str, Any]) -> str:
    resources = target.get("resources") or []
    if not resources:
        raise ValueError("elb.access_logs_are_disabled requires a target resource")
    rec = resources[0]
    ids = rec.get("ids") or []
    if ids:
        return str(ids[0])
    arn = rec.get("arn") or ""
    if isinstance(arn, str) and "loadbalancer/" in arn:
        return arn.split("loadbalancer/", 1)[1]
    raise ValueError("Unable to determine ELB name from target resource")


def access_logs_are_disabled(session: Any, target: dict[str, Any]) -> bool:
    """True if access logging is disabled on the target Classic ELB."""
    name = _extract_elb_name(target)
    region = target.get("region")
    elb = session.client("elb", region_name=region) if region else session.client("elb")
    resp = elb.describe_load_balancer_attributes(LoadBalancerName=name)
    attrs = resp.get("LoadBalancerAttributes") or {}
    return not bool((attrs.get("AccessLog") or {}).get("Enabled", False))
