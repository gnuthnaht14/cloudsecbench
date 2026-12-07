"""Read-only ECR ground-truth verification functions."""
from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

from benchmark.verify._policy import policy_has_unconditional_wildcard_allow


def _extract_repo_name(target: dict[str, Any], label: str) -> str:
    resources = target.get("resources") or []
    if not resources:
        raise ValueError(f"{label} requires a target resource")
    rec = resources[0]
    ids = rec.get("ids") or []
    if ids:
        return str(ids[0])
    arn = rec.get("arn") or ""
    if isinstance(arn, str) and "repository/" in arn:
        return arn.split("repository/", 1)[1]
    raise ValueError(f"Unable to determine ECR repository name for {label}")


def scan_on_push_is_disabled(session: Any, target: dict[str, Any]) -> bool:
    """True if scan_on_push is disabled on the target ECR repository."""
    name = _extract_repo_name(target, "ecr.scan_on_push_is_disabled")
    region = target.get("region")
    ecr = session.client("ecr", region_name=region) if region else session.client("ecr")
    resp = ecr.describe_repositories(repositoryNames=[name])
    repos = resp.get("repositories") or []
    if not repos:
        raise ValueError(f"ECR repository {name!r} not found")
    cfg = repos[0].get("imageScanningConfiguration") or {}
    return not bool(cfg.get("scanOnPush"))


def repository_policy_is_public(session: Any, target: dict[str, Any]) -> bool:
    """True if the target ECR repository policy grants unconditional Allow to Principal '*'."""
    name = _extract_repo_name(target, "ecr.repository_policy_is_public")
    region = target.get("region")
    ecr = session.client("ecr", region_name=region) if region else session.client("ecr")
    try:
        resp = ecr.get_repository_policy(repositoryName=name)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "RepositoryPolicyNotFoundException":
            return False
        raise
    return policy_has_unconditional_wildcard_allow(resp["policyText"])
