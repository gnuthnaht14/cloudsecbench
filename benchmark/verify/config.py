"""Read-only AWS Config ground-truth verification functions."""
from __future__ import annotations

from typing import Any


def recorder_is_not_recording(session: Any, target: dict[str, Any]) -> bool:
    """True if no AWS Config configuration recorder is actively recording."""
    region = target.get("region")
    cfg = session.client("config", region_name=region) if region else session.client("config")
    resp = cfg.describe_configuration_recorder_status()
    statuses = resp.get("ConfigurationRecordersStatus") or []
    return not any(bool(s.get("recording", False)) for s in statuses)
