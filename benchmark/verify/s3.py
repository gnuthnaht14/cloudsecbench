"""Read-only S3 ground-truth verification functions."""
from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError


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
