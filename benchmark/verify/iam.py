"""Read-only IAM ground-truth verification functions."""
from __future__ import annotations

import json
from typing import Any
from urllib.parse import unquote

from botocore.exceptions import ClientError

from benchmark.verify._policy import is_wildcard_principal, parse_policy_statements


def _get_password_policy(session: Any) -> dict[str, Any] | None:
    iam = session.client("iam")
    try:
        resp = iam.get_account_password_policy()
        return dict(resp.get("PasswordPolicy") or {})
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NoSuchEntity":
            return None
        raise


def password_min_length_below_14(session: Any, target: dict[str, Any]) -> bool:
    pol = _get_password_policy(session)
    if pol is None:
        return True
    return (pol.get("MinimumPasswordLength") or 0) < 14


def password_no_lowercase(session: Any, target: dict[str, Any]) -> bool:
    pol = _get_password_policy(session)
    if pol is None:
        return True
    return not bool(pol.get("RequireLowercaseCharacters"))


def password_no_numbers(session: Any, target: dict[str, Any]) -> bool:
    pol = _get_password_policy(session)
    if pol is None:
        return True
    return not bool(pol.get("RequireNumbers"))


def password_no_uppercase(session: Any, target: dict[str, Any]) -> bool:
    pol = _get_password_policy(session)
    if pol is None:
        return True
    return not bool(pol.get("RequireUppercaseCharacters"))


def password_no_symbols(session: Any, target: dict[str, Any]) -> bool:
    pol = _get_password_policy(session)
    if pol is None:
        return True
    return not bool(pol.get("RequireSymbols"))


def password_reuse_below_24(session: Any, target: dict[str, Any]) -> bool:
    pol = _get_password_policy(session)
    if pol is None:
        return True
    return (pol.get("PasswordReusePrevention") or 0) < 24


def password_max_age_over_90(session: Any, target: dict[str, Any]) -> bool:
    pol = _get_password_policy(session)
    if pol is None:
        return True
    if not bool(pol.get("ExpirePasswords")):
        return True
    return (pol.get("MaxPasswordAge") or 9999) > 90


def _extract_role_name(target: dict[str, Any], label: str) -> str:
    resources = target.get("resources") or []
    if not resources:
        raise ValueError(f"{label} requires a target resource")
    rec = resources[0]
    ids = rec.get("ids") or []
    if ids:
        return str(ids[0])
    arn = rec.get("arn") or ""
    if isinstance(arn, str) and ":role/" in arn:
        return arn.split(":role/", 1)[1].rsplit("/", 1)[-1]
    raise ValueError(f"Unable to determine IAM RoleName for {label}")


def _parse_iam_doc(doc: object) -> list[dict[str, Any]]:
    if isinstance(doc, str):
        return parse_policy_statements(json.loads(unquote(doc)))
    if isinstance(doc, dict):
        return parse_policy_statements(doc)
    return []


def role_trust_allows_all(session: Any, target: dict[str, Any]) -> bool:
    """True if the target role trust policy allows wildcard Principal '*'."""
    role_name = _extract_role_name(target, "iam.role_trust_allows_all")
    iam = session.client("iam")
    resp = iam.get_role(RoleName=role_name)
    stmts = _parse_iam_doc((resp.get("Role") or {}).get("AssumeRolePolicyDocument"))
    return any(
        s.get("Effect") == "Allow" and is_wildcard_principal(s.get("Principal"))
        for s in stmts
    )


def _has_mfa_present_true(stmt: dict[str, Any]) -> bool:
    cond = stmt.get("Condition") or {}
    if not isinstance(cond, dict):
        return False
    for op in ("Bool", "BoolIfExists"):
        op_map = cond.get(op)
        if isinstance(op_map, dict):
            val = op_map.get("aws:MultiFactorAuthPresent")
            if val is True or (isinstance(val, str) and val.lower() == "true"):
                return True
    return False


def role_trust_missing_mfa(session: Any, target: dict[str, Any]) -> bool:
    """True if any Allow statement in role trust policy lacks aws:MultiFactorAuthPresent=true."""
    role_name = _extract_role_name(target, "iam.role_trust_missing_mfa")
    iam = session.client("iam")
    resp = iam.get_role(RoleName=role_name)
    stmts = _parse_iam_doc((resp.get("Role") or {}).get("AssumeRolePolicyDocument"))
    allows = [s for s in stmts if s.get("Effect") == "Allow"]
    if not allows:
        return True
    return not all(_has_mfa_present_true(s) for s in allows)


def _extract_policy_arn(target: dict[str, Any], label: str) -> str:
    resources = target.get("resources") or []
    if not resources:
        raise ValueError(f"{label} requires a target resource")
    rec = resources[0]
    arn = rec.get("arn")
    if isinstance(arn, str) and arn.startswith("arn:"):
        return arn
    for item in rec.get("ids") or []:
        if isinstance(item, str) and item.startswith("arn:"):
            return item
    raise ValueError(f"Unable to determine IAM PolicyArn for {label}")


def _is_wildcard_field(val: object) -> bool:
    if val == "*":
        return True
    if isinstance(val, list) and "*" in val:
        return True
    return False


def managed_policy_is_admin(session: Any, target: dict[str, Any]) -> bool:
    """True if the target customer-managed policy grants Action='*' on Resource='*'."""
    policy_arn = _extract_policy_arn(target, "iam.managed_policy_is_admin")
    iam = session.client("iam")
    pol_resp = iam.get_policy(PolicyArn=policy_arn)
    ver_id = (pol_resp.get("Policy") or {}).get("DefaultVersionId")
    if not ver_id:
        raise ValueError(f"IAM policy {policy_arn!r} has no DefaultVersionId")
    ver_resp = iam.get_policy_version(PolicyArn=policy_arn, VersionId=ver_id)
    doc = (ver_resp.get("PolicyVersion") or {}).get("Document")
    for stmt in _parse_iam_doc(doc):
        if (
            stmt.get("Effect") == "Allow"
            and _is_wildcard_field(stmt.get("Action"))
            and _is_wildcard_field(stmt.get("Resource"))
        ):
            return True
    return False
