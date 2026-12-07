"""Read-only SES ground-truth verification functions."""
from __future__ import annotations

from typing import Any

from benchmark.verify._policy import policy_has_unconditional_wildcard_allow


def _extract_identity(target: dict[str, Any]) -> str:
    resources = target.get("resources") or []
    if not resources:
        raise ValueError("ses.identity_policy_is_world_accessible requires a target resource")
    rec = resources[0]
    ids = rec.get("ids") or []
    if ids:
        return str(ids[0])
    arn = rec.get("arn") or ""
    if isinstance(arn, str) and "identity/" in arn:
        return arn.split("identity/", 1)[1]
    raise ValueError("Unable to determine SES identity from target resource")


def identity_policy_is_world_accessible(session: Any, target: dict[str, Any]) -> bool:
    """True if any SES identity policy grants unconditional Allow to Principal '*'."""
    ident = _extract_identity(target)
    region = target.get("region")
    ses = session.client("ses", region_name=region) if region else session.client("ses")
    listed = ses.list_identity_policies(Identity=ident)
    names = listed.get("PolicyNames") or []
    if not names:
        return False
    resp = ses.get_identity_policies(Identity=ident, PolicyNames=names)
    policies = resp.get("Policies") or {}
    return any(policy_has_unconditional_wildcard_allow(p) for p in policies.values())
