"""Shared policy and target extraction helpers for verify functions."""
from __future__ import annotations

import json
from typing import Any


def is_wildcard_principal(principal: object) -> bool:
    """True if an IAM policy Principal grants access to '*'."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws = principal.get("AWS")
        if aws == "*":
            return True
        if isinstance(aws, list) and "*" in aws:
            return True
    return False


def parse_policy_statements(policy_raw: str | dict[str, Any]) -> list[dict[str, Any]]:
    """Parse a JSON IAM/resource policy string or dict into Statement dicts."""
    policy = json.loads(policy_raw) if isinstance(policy_raw, str) else policy_raw
    if not isinstance(policy, dict):
        return []
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    return [s for s in statements if isinstance(s, dict)]


def policy_has_unconditional_wildcard_allow(policy_raw: str | dict[str, Any]) -> bool:
    """True if any Statement is Effect=Allow with Principal '*' and no Condition."""
    for stmt in parse_policy_statements(policy_raw):
        if (
            stmt.get("Effect") == "Allow"
            and is_wildcard_principal(stmt.get("Principal"))
            and not stmt.get("Condition")
        ):
            return True
    return False


def extract_first_id(target: dict[str, Any], label: str) -> str:
    """Return the first non-empty ID from target.resources[0].ids."""
    resources = target.get("resources") or []
    if not resources:
        raise ValueError(f"{label} requires a target resource")
    rec = resources[0]
    ids = rec.get("ids") or []
    if ids:
        return str(ids[0])
    raise ValueError(f"Unable to determine resource ID for {label}")
