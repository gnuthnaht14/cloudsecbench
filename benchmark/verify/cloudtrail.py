"""Read-only CloudTrail ground-truth verification functions."""
from __future__ import annotations

from typing import Any


def _extract_trail_id(target: dict[str, Any]) -> str:
    resources = target.get("resources") or []
    if not resources:
        raise ValueError("cloudtrail.log_file_validation_is_disabled requires a target resource")
    rec = resources[0]
    arn = rec.get("arn")
    if isinstance(arn, str) and arn:
        return arn
    ids = rec.get("ids") or []
    if ids:
        return str(ids[0])
    raise ValueError("Unable to determine CloudTrail trail identifier from target resource")


def log_file_validation_is_disabled(session: Any, target: dict[str, Any]) -> bool:
    """True if log file integrity validation is disabled on the target CloudTrail trail."""
    trail_id = _extract_trail_id(target)
    region = target.get("region")
    ct = (
        session.client("cloudtrail", region_name=region)
        if region
        else session.client("cloudtrail")
    )
    resp = ct.describe_trails(trailNameList=[trail_id])
    trails = resp.get("trailList") or []
    if not trails:
        raise LookupError(f"CloudTrail trail {trail_id!r} not found")
    return not bool(trails[0].get("LogFileValidationEnabled", False))
