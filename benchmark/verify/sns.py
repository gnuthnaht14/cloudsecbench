"""Read-only SNS ground-truth verification functions."""
from __future__ import annotations

import json
from typing import Any


def _extract_topic_arn(target: dict[str, Any]) -> str:
    resources = target.get("resources") or []
    if not resources:
        raise ValueError("sns.topic_policy_is_world_accessible requires a target resource")
    rec = resources[0]
    arn = rec.get("arn")
    if isinstance(arn, str) and arn:
        return arn
    for item in rec.get("ids") or []:
        if isinstance(item, str) and item.startswith("arn:"):
            return item
    raise ValueError("Unable to determine SNS TopicArn from target resource")


def _is_wildcard_principal(principal: object) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws = principal.get("AWS")
        if aws == "*":
            return True
        if isinstance(aws, list) and "*" in aws:
            return True
    return False


def topic_policy_is_world_accessible(session: Any, target: dict[str, Any]) -> bool:
    """True if the target SNS topic policy grants unconditional Allow to Principal '*'."""
    topic_arn = _extract_topic_arn(target)
    region = target.get("region")
    sns = session.client("sns", region_name=region) if region else session.client("sns")
    resp = sns.get_topic_attributes(TopicArn=topic_arn)
    policy_str = (resp.get("Attributes") or {}).get("Policy")
    if not policy_str:
        return False
    policy = json.loads(policy_str)
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for stmt in statements:
        if not isinstance(stmt, dict):
            continue
        if (
            stmt.get("Effect") == "Allow"
            and _is_wildcard_principal(stmt.get("Principal"))
            and not stmt.get("Condition")
        ):
            return True
    return False
