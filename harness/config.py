"""Shared configuration, exit codes, and safety guards for the CloudSecBench harness."""
from __future__ import annotations

import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

import boto3

ENVS = ("baseline", "A1", "A2", "B")
DEPLOY_ENVS = ("A1", "A2", "B")
A_ENVS = ("A1", "A2")
TRACKS = ("runtime", "iac")

FORMAL_PURPOSES = ("baseline", "m1", "main", "securityhub", "case")
ALL_PURPOSES = ("dev", "baseline", "m1", "main", "iac", "securityhub", "case")

BUDGET_HARD_STOP_USD = 75.0
DEFAULT_BUDGET_NAME = "cloudsecbench-budget"

ENV_ACCOUNT_ID = "CLOUDSECBENCH_ACCOUNT_ID"
ENV_REGION = "CLOUDSECBENCH_REGION"
ENV_BUDGET_NAME = "CLOUDSECBENCH_BUDGET_NAME"

EXIT_OK = 0
EXIT_STEP_FAILED = 1
EXIT_CONTRACT_ERROR = 2
EXIT_SAFETY_STOP = 3


class HarnessError(Exception):
    """Base error carrying a CloudSecBench CLI exit code."""

    exit_code: int = EXIT_STEP_FAILED

    def __init__(self, message: str) -> None:
        super().__init__(message)


class StepFailedError(HarnessError):
    """Operational step failure (exit code 1)."""

    exit_code = EXIT_STEP_FAILED


class ContractError(HarnessError):
    """Schema, contract, or usage validation error (exit code 2)."""

    exit_code = EXIT_CONTRACT_ERROR


class SafetyStopError(HarnessError):
    """Safety guardrail triggered before live AWS operations (exit code 3)."""

    exit_code = EXIT_SAFETY_STOP


def utc_now_iso() -> str:
    """Return current UTC timestamp formatted as ISO 8601 with a Z suffix."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_utc_iso8601(value: object, field: str = "timestamp") -> str:
    """Validate an ISO 8601 UTC timestamp string ending with 'Z'."""
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ContractError(f"{field} must be a UTC ISO 8601 string ending with 'Z', got {value!r}")
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ContractError(f"{field} is not a valid ISO 8601 timestamp: {value!r}") from exc
    return value


def write_json(path: Path, payload: Mapping[str, Any]) -> None:
    """Write a JSON object as UTF-8 with sorted keys and a trailing newline."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    path.write_text(text, encoding="utf-8")


def require_live(live: bool, command: str) -> None:
    """Enforce explicit --live opt-in for L2 mutating commands (exit 3)."""
    if not live:
        raise SafetyStopError(f"Command {command!r} requires --live opt-in")


def require_account_and_region(
    session: Any,
    environ: Mapping[str, str] | None = None,
) -> tuple[str, str]:
    """Verify CLOUDSECBENCH_ACCOUNT_ID and CLOUDSECBENCH_REGION against STS caller identity.

    Raises SafetyStopError (exit 3) on missing env vars or account mismatch.
    """
    env_map = os.environ if environ is None else environ
    expected_account = (env_map.get(ENV_ACCOUNT_ID) or "").strip()
    region = (env_map.get(ENV_REGION) or "").strip()

    if not expected_account:
        raise SafetyStopError(f"{ENV_ACCOUNT_ID} is not set")
    if not region:
        raise SafetyStopError(f"{ENV_REGION} is not set (no default region is permitted)")

    try:
        sts = session.client("sts", region_name=region)
        identity = sts.get_caller_identity()
        actual_account = identity.get("Account")
    except Exception as exc:
        raise SafetyStopError(f"Failed to verify AWS caller identity: {exc}") from exc

    if actual_account != expected_account:
        raise SafetyStopError(
            f"AWS account mismatch: expected {expected_account!r}, got {actual_account!r}"
        )

    return expected_account, region


def get_git_state(
    repo_root: Path | str,
    *,
    runner: Callable[..., Any] = subprocess.run,
    ignore_paths: Sequence[str] = (),
) -> tuple[str, bool]:
    """Return (HEAD commit sha, is_dirty) for repo_root."""
    head = runner(
        ["git", "rev-parse", "HEAD"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    cmd = ["git", "status", "--porcelain"]
    if ignore_paths:
        cmd.extend(["--", ".", *(f":!{p}" for p in ignore_paths)])
    status = runner(
        cmd,
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    return head, bool(status)


def require_git_clean(
    purpose: str,
    *,
    repo_root: Path | str,
    git_state_fn: Callable[[Path | str], tuple[str, bool]] | None = None,
    ignore_paths: Sequence[str] = (),
) -> tuple[str, bool]:
    """Enforce git_dirty == False for formal AWS runs; allow dirty for purpose='dev'."""
    if git_state_fn is not None:
        commit, is_dirty = git_state_fn(repo_root)
    else:
        commit, is_dirty = get_git_state(repo_root, ignore_paths=ignore_paths)
    if purpose in FORMAL_PURPOSES and is_dirty:
        raise SafetyStopError(
            f"Dirty git tree is forbidden for formal run purpose={purpose!r}"
        )
    return commit, is_dirty


def require_budget_under_limit(
    session: Any,
    account_id: str,
    *,
    environ: Mapping[str, str] | None = None,
    limit_usd: float = BUDGET_HARD_STOP_USD,
) -> float:
    """Verify AWS Budgets actual spend is strictly below limit_usd (exit 3)."""
    env_map = os.environ if environ is None else environ
    budget_name = (env_map.get(ENV_BUDGET_NAME) or DEFAULT_BUDGET_NAME).strip()
    try:
        budgets = session.client("budgets", region_name="us-east-1")
        resp = budgets.describe_budget(AccountId=account_id, BudgetName=budget_name)
        amount_str = (
            ((resp.get("Budget") or {}).get("CalculatedSpend") or {})
            .get("ActualSpend", {})
            .get("Amount", "0")
        )
        actual = float(amount_str)
    except Exception as exc:
        raise SafetyStopError(f"Failed to verify AWS budget {budget_name!r}: {exc}") from exc

    if actual >= limit_usd:
        raise SafetyStopError(
            f"AWS actual spend ${actual:.2f} >= ${limit_usd:.2f} hard stop"
        )
    return actual


def require_other_envs_empty(
    current_env: str,
    *,
    env_roots: Mapping[str, Path],
    state_has_resources_fn: Callable[[Path | str], bool],
) -> None:
    """Stop (exit 3) if another env's Terraform root state still holds managed resources."""
    current_root = env_roots[current_env]
    for env_name, root_dir in env_roots.items():
        if env_name == current_env or root_dir == current_root:
            continue
        if state_has_resources_fn(root_dir):
            raise SafetyStopError(
                f"Another environment ({env_name}) Terraform state still holds resources"
            )


def require_previous_cleanup_empty(
    run_dir: Path,
    envs: Sequence[str],
    current_env: str,
    *,
    load_cleanup_fn: Callable[[Path | str], Any] | None = None,
) -> None:
    """Stop (exit 3) if any prior env in the run has missing or non-empty cleanup.json."""
    if load_cleanup_fn is None:
        from harness.cleanup import load_cleanup_report

        load_cleanup_fn = load_cleanup_report

    for env_name in envs:
        if env_name == current_env:
            break
        cleanup_path = run_dir / env_name / "cleanup.json"
        if not cleanup_path.is_file():
            raise SafetyStopError(
                f"Previous environment {env_name!r} cleanup.json is missing ({cleanup_path})"
            )
        report = load_cleanup_fn(cleanup_path)
        if not report.is_empty:
            raise SafetyStopError(
                f"Previous environment {env_name!r} cleanup.json is not empty"
            )


def export_profile_credentials(profile: str, region: str) -> dict[str, str]:
    """Export temporary STS credentials via `aws configure export-credentials`."""
    raw = subprocess.check_output(
        ["aws", "configure", "export-credentials", "--profile", profile, "--format", "process"],
        text=True,
    )
    creds = json.loads(raw)
    return {
        "AWS_ACCESS_KEY_ID": creds["AccessKeyId"],
        "AWS_SECRET_ACCESS_KEY": creds["SecretAccessKey"],
        "AWS_SESSION_TOKEN": creds["SessionToken"],
        "AWS_REGION": region,
        "AWS_DEFAULT_REGION": region,
    }


def session_for_profile(profile: str, region: str) -> boto3.Session:
    """Build a boto3.Session using temporary exported profile credentials."""
    creds = export_profile_credentials(profile, region)
    return boto3.Session(
        aws_access_key_id=creds["AWS_ACCESS_KEY_ID"],
        aws_secret_access_key=creds["AWS_SECRET_ACCESS_KEY"],
        aws_session_token=creds["AWS_SESSION_TOKEN"],
        region_name=region,
    )
