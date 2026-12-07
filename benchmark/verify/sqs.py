"""Read-only SQS ground-truth verification functions."""
from __future__ import annotations

from typing import Any

from benchmark.verify._policy import policy_has_unconditional_wildcard_allow


def _extract_queue_url(sqs: Any, target: dict[str, Any]) -> str:
    resources = target.get("resources") or []
    if not resources:
        raise ValueError("sqs.queue_policy_is_world_accessible requires a target resource")
    rec = resources[0]
    ids = rec.get("ids") or []
    for item in ids:
        if isinstance(item, str) and item.startswith("https://"):
            return item
    if ids:
        resp = sqs.get_queue_url(QueueName=str(ids[0]))
        return str(resp["QueueUrl"])
    arn = rec.get("arn") or ""
    if isinstance(arn, str) and ":" in arn:
        qname = arn.rsplit(":", 1)[-1]
        resp = sqs.get_queue_url(QueueName=qname)
        return str(resp["QueueUrl"])
    raise ValueError("Unable to determine SQS QueueUrl from target resource")


def queue_policy_is_world_accessible(session: Any, target: dict[str, Any]) -> bool:
    """True if the target SQS queue policy grants unconditional Allow to Principal '*'."""
    region = target.get("region")
    sqs = session.client("sqs", region_name=region) if region else session.client("sqs")
    queue_url = _extract_queue_url(sqs, target)
    resp = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["Policy"])
    policy_str = (resp.get("Attributes") or {}).get("Policy")
    if not policy_str:
        return False
    return policy_has_unconditional_wildcard_allow(policy_str)
