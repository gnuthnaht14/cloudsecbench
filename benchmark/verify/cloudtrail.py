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


def s3_data_logging_is_disabled(session: Any, target: dict[str, Any]) -> bool:
    """True if no trail in target region logs All S3 object-level data events."""
    region = target.get("region")
    ct = session.client("cloudtrail", region_name=region) if region else session.client("cloudtrail")
    resp = ct.describe_trails(includeShadowTrails=True)
    for trail in resp.get("trailList") or []:
        arn = trail.get("TrailARN") or trail.get("Name")
        if not arn:
            continue
        sel_resp = ct.get_event_selectors(TrailName=arn)
        for es in sel_resp.get("EventSelectors") or []:
            if es.get("ReadWriteType") != "All":
                continue
            for dr in es.get("DataResources") or []:
                if dr.get("Type") == "AWS::S3::Object":
                    vals = dr.get("Values") or []
                    if any(v in ("arn:aws:s3", "arn:aws:s3:::") for v in vals):
                        return False
        for aes in sel_resp.get("AdvancedEventSelectors") or []:
            for fc in aes.get("FieldSelectors") or []:
                if fc.get("Field") == "resources.type" and "AWS::S3::Object" in (fc.get("Equals") or []):
                    return False
    return True


def logging_is_disabled(session: Any, target: dict[str, Any]) -> bool:
    """True if no trail in target region currently has IsLogging == True."""
    region = target.get("region")
    ct = session.client("cloudtrail", region_name=region) if region else session.client("cloudtrail")
    resp = ct.describe_trails(includeShadowTrails=True)
    for trail in resp.get("trailList") or []:
        arn = trail.get("TrailARN") or trail.get("Name")
        if not arn:
            continue
        status = ct.get_trail_status(Name=arn)
        if bool(status.get("IsLogging", False)):
            return False
    return True


def trail_is_not_configured(session: Any, target: dict[str, Any]) -> bool:
    """True if no CloudTrail trail exists in target region."""
    region = target.get("region")
    ct = session.client("cloudtrail", region_name=region) if region else session.client("cloudtrail")
    resp = ct.describe_trails(includeShadowTrails=True)
    return len(resp.get("trailList") or []) == 0

