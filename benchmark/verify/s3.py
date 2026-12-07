"""Read-only S3 ground-truth verification functions."""
from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

from benchmark.verify._policy import is_wildcard_principal, parse_policy_statements


def _extract_bucket_name(target: dict[str, Any]) -> str:
    resources = target.get("resources") or []
    if not resources:
        raise ValueError("s3.bucket_policy_is_public requires a target resource")
    rec = resources[0]
    ids = rec.get("ids") or []
    if ids:
        return str(ids[0])
    arn = rec.get("arn") or ""
    if isinstance(arn, str) and ":::" in arn:
        return arn.split(":::", 1)[1]
    raise ValueError("Unable to determine S3 bucket name from target resource")


def bucket_policy_is_public(session: Any, target: dict[str, Any]) -> bool:
    """True if the target bucket policy grants public access; False otherwise.

    Raises on any API/target error except NoSuchBucketPolicy (which means False).
    """
    bucket = _extract_bucket_name(target)
    region = target.get("region")
    s3 = session.client("s3", region_name=region) if region else session.client("s3")
    try:
        resp = s3.get_bucket_policy_status(Bucket=bucket)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NoSuchBucketPolicy":
            return False
        raise
    return bool(resp["PolicyStatus"]["IsPublic"])


def allows_cleartext(session: Any, target: dict[str, Any]) -> bool:
    """True if the target bucket lacks a Deny policy on aws:SecureTransport == false."""
    bucket = _extract_bucket_name(target)
    region = target.get("region")
    s3 = session.client("s3", region_name=region) if region else session.client("s3")
    try:
        resp = s3.get_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NoSuchBucketPolicy":
            return True
        raise
    policy_str = resp.get("Policy") or ""
    if not policy_str:
        return True
    for stmt in parse_policy_statements(policy_str):
        if stmt.get("Effect") != "Deny" or not is_wildcard_principal(stmt.get("Principal")):
            continue
        cond = stmt.get("Condition") or {}
        if not isinstance(cond, dict):
            continue
        for op in ("Bool", "BoolIfExists"):
            op_map = cond.get(op)
            if isinstance(op_map, dict):
                val = op_map.get("aws:SecureTransport")
                if val is False or (isinstance(val, str) and val.lower() == "false"):
                    return False
    return True


def logging_is_disabled(session: Any, target: dict[str, Any]) -> bool:
    """True if server access logging is disabled on the target bucket."""
    bucket = _extract_bucket_name(target)
    region = target.get("region")
    s3 = session.client("s3", region_name=region) if region else session.client("s3")
    resp = s3.get_bucket_logging(Bucket=bucket)
    return not bool(resp.get("LoggingEnabled"))


def versioning_is_disabled(session: Any, target: dict[str, Any]) -> bool:
    """True if object versioning is not Enabled on the target bucket."""
    bucket = _extract_bucket_name(target)
    region = target.get("region")
    s3 = session.client("s3", region_name=region) if region else session.client("s3")
    resp = s3.get_bucket_versioning(Bucket=bucket)
    return resp.get("Status") != "Enabled"


def website_is_enabled(session: Any, target: dict[str, Any]) -> bool:
    """True if static website hosting is configured on the target bucket."""
    bucket = _extract_bucket_name(target)
    region = target.get("region")
    s3 = session.client("s3", region_name=region) if region else session.client("s3")
    try:
        s3.get_bucket_website(Bucket=bucket)
        return True
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NoSuchWebsiteConfiguration":
            return False
        raise

