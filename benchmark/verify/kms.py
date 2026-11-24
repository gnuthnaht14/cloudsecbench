"""Read-only KMS ground-truth verification functions."""
from __future__ import annotations

from typing import Any

from benchmark.verify._policy import policy_has_unconditional_wildcard_allow


def _extract_key_id(target: dict[str, Any]) -> str:
    resources = target.get("resources") or []
    if not resources:
        raise ValueError("kms.key_rotation_is_disabled requires a target resource")
    rec = resources[0]
    arn = rec.get("arn")
    if isinstance(arn, str) and arn:
        return arn
    ids = rec.get("ids") or []
    if ids:
        return str(ids[0])
    raise ValueError("Unable to determine KMS KeyId from target resource")


def key_rotation_is_disabled(session: Any, target: dict[str, Any]) -> bool:
    """True if automatic annual rotation is disabled on the target KMS key."""
    key_id = _extract_key_id(target)
    region = target.get("region")
    kms = session.client("kms", region_name=region) if region else session.client("kms")
    resp = kms.get_key_rotation_status(KeyId=key_id)
    return not bool(resp["KeyRotationEnabled"])


def key_policy_is_exposed(session: Any, target: dict[str, Any]) -> bool:
    """True if the target KMS key default policy allows unconditional Principal '*'."""
    key_id = _extract_key_id(target)
    region = target.get("region")
    kms = session.client("kms", region_name=region) if region else session.client("kms")
    resp = kms.get_key_policy(KeyId=key_id, PolicyName="default")
    return policy_has_unconditional_wildcard_allow(resp["Policy"])

