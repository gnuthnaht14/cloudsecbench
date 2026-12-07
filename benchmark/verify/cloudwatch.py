"""Read-only CloudWatch ground-truth verification functions."""
from __future__ import annotations

from typing import Any


def _extract_alarm_name(target: dict[str, Any]) -> str:
    resources = target.get("resources") or []
    if not resources:
        raise ValueError("cloudwatch.alarm_has_no_actions requires a target resource")
    rec = resources[0]
    ids = rec.get("ids") or []
    if ids:
        return str(ids[0])
    arn = rec.get("arn") or ""
    if isinstance(arn, str) and ":alarm:" in arn:
        return arn.split(":alarm:", 1)[1]
    raise ValueError("Unable to determine CloudWatch alarm name from target resource")


def alarm_has_no_actions(session: Any, target: dict[str, Any]) -> bool:
    """True if the target CloudWatch metric alarm has no AlarmActions configured."""
    name = _extract_alarm_name(target)
    region = target.get("region")
    cw = session.client("cloudwatch", region_name=region) if region else session.client("cloudwatch")
    resp = cw.describe_alarms(AlarmNames=[name])
    alarms = resp.get("MetricAlarms") or []
    if not alarms:
        raise ValueError(f"CloudWatch alarm {name!r} not found")
    return len(alarms[0].get("AlarmActions") or []) == 0
