"""Prowler 5.48.0 runtime adapter."""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from harness.adapters.base import (
    FINDING_SCHEMA,
    TOOL_ERROR_SCHEMA,
    Finding,
    RunResult,
    ScanContext,
    ToolError,
)
from harness.config import StepFailedError

NAME = "prowler"
TRACK = "runtime"
GROUP = 1
PINNED_VERSION = "5.48.0"
POLICY_FILE = "policies/prowler.json"
COMMAND = [
    "prowler",
    "aws",
    "--region",
    "{region}",
    "--scan-unused-services",
    "--output-formats",
    "json-ocsf",
    "--output-directory",
    "{raw_dir}",
    "--output-filename",
    "prowler",
    "--no-banner",
]
SUCCESS_EXIT_CODES = frozenset({0, 3})

_VERSION_RE = re.compile(r"(\d+\.\d+\.\d+)")
_LOG_SERVICE_PREFIX_RE = re.compile(
    r"\b([a-z0-9]+)\s+--\s+(?:ClientError|BotoCoreError|EndpointConnectionError|Exception)\b",
    re.IGNORECASE,
)
_LOG_KNOWN_SERVICE_RE = re.compile(
    r"\b(s3|ec2|iam|kms|sns|sqs|cloudtrail|cloudwatch|config|ecr|eks|elb|elbv2|"
    r"glacier|rds|redshift|ses|sts|logs|acm|cloudformation|lightsail|athena|"
    r"shield|inspector2|macie2|backup|glue|lambda|apigateway|dynamodb)\b"
)


def installed_version(*, runner: Callable[..., Any] = subprocess.run) -> str:
    """Return the installed Prowler version string or raise StepFailedError."""
    try:
        proc = runner(
            ["prowler", "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise StepFailedError(f"Failed to invoke prowler --version: {exc}") from exc

    output = f"{proc.stdout or ''}\n{proc.stderr or ''}"
    match = _VERSION_RE.search(output)
    if proc.returncode != 0 or not match:
        raise StepFailedError(
            f"Could not determine installed Prowler version (rc={proc.returncode}): {output.strip()}"
        )
    return match.group(1)


def _export_profile_creds(profile: str, region: str) -> dict[str, str]:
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


def _build_command(ctx: ScanContext) -> list[str]:
    return [
        arg.format(region=ctx.region, raw_dir=str(ctx.raw_dir))
        for arg in COMMAND
    ]


def run(
    ctx: ScanContext,
    *,
    runner: Callable[..., Any] = subprocess.run,
    version_fn: Callable[[], str] | None = None,
    env_override: Mapping[str, str] | None = None,
    timeout_seconds: int = 1800,
) -> RunResult:
    """Execute Prowler into ctx.raw_dir; refuses version mismatch, turns crashes into ToolError."""
    actual_version = (version_fn or installed_version)()
    if actual_version != PINNED_VERSION:
        raise StepFailedError(
            f"Prowler version mismatch: installed {actual_version!r}, expected {PINNED_VERSION!r}"
        )

    ctx.raw_dir.mkdir(parents=True, exist_ok=True)
    cmd = _build_command(ctx)
    proc_env = dict(os.environ)
    if env_override is not None:
        proc_env.update(env_override)
    elif ctx.aws_profile:
        proc_env.update(_export_profile_creds(ctx.aws_profile, ctx.region))

    log_path = ctx.raw_dir / "prowler.log"
    t0 = time.monotonic()
    try:
        proc = runner(
            cmd,
            env=proc_env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        duration = time.monotonic() - t0
        log_text = f"{exc.stdout or ''}\n{exc.stderr or ''}"
        log_path.write_text(log_text, encoding="utf-8")
        err = ToolError(
            schema=TOOL_ERROR_SCHEMA,
            run_id=ctx.run_id,
            env=ctx.env,
            tool=NAME,
            kind="timeout",
            service="*",
            region=ctx.region,
            message=f"Prowler timed out after {timeout_seconds}s",
            raw_ref="raw/prowler/prowler.log#1",
        )
        return RunResult(
            tool=NAME,
            env=ctx.env,
            exit_code=-1,
            raw_dir=ctx.raw_dir,
            duration_seconds=duration,
            errors=(err,),
        )
    except OSError as exc:
        duration = time.monotonic() - t0
        log_path.write_text(f"OSError: {exc}\n", encoding="utf-8")
        err = ToolError(
            schema=TOOL_ERROR_SCHEMA,
            run_id=ctx.run_id,
            env=ctx.env,
            tool=NAME,
            kind="crash",
            service="*",
            region=ctx.region,
            message=f"Failed to launch Prowler: {exc}",
            raw_ref="raw/prowler/prowler.log#1",
        )
        return RunResult(
            tool=NAME,
            env=ctx.env,
            exit_code=-1,
            raw_dir=ctx.raw_dir,
            duration_seconds=duration,
            errors=(err,),
        )

    duration = time.monotonic() - t0
    log_text = ""
    if proc.stdout:
        log_text += proc.stdout
    if proc.stderr:
        if log_text and not log_text.endswith("\n"):
            log_text += "\n"
        log_text += proc.stderr
    log_path.write_text(log_text, encoding="utf-8")

    errors: tuple[ToolError, ...] = ()
    if proc.returncode not in SUCCESS_EXIT_CODES:
        errors = (
            ToolError(
                schema=TOOL_ERROR_SCHEMA,
                run_id=ctx.run_id,
                env=ctx.env,
                tool=NAME,
                kind="crash",
                service="*",
                region=ctx.region,
                message=f"Prowler exited with unexpected code {proc.returncode}",
                raw_ref="raw/prowler/prowler.log#1",
            ),
        )

    return RunResult(
        tool=NAME,
        env=ctx.env,
        exit_code=proc.returncode,
        raw_dir=ctx.raw_dir,
        duration_seconds=duration,
        errors=errors,
    )


def _infer_log_error_kind(line: str) -> str | None:
    lower = line.lower()
    if "accessdenied" in lower or "access denied" in lower or "unauthorizedoperation" in lower:
        return "access_denied"
    if "throttl" in lower or "rate exceeded" in lower or "too many requests" in lower:
        return "throttled"
    if "timed out" in lower or "read timeout" in lower or "connect timeout" in lower:
        return "timeout"
    return None


def _infer_log_service(line: str) -> str:
    m = _LOG_SERVICE_PREFIX_RE.search(line)
    if m:
        return m.group(1).lower()
    m2 = _LOG_KNOWN_SERVICE_RE.search(line.lower())
    if m2:
        return m2.group(1).lower()
    return "*"


def _parse_log_errors(log_path: Path, ctx: ScanContext) -> list[ToolError]:
    if not log_path.is_file():
        return []
    errors: list[ToolError] = []
    for lineno, line in enumerate(log_path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        kind = _infer_log_error_kind(line)
        if kind is None:
            continue
        errors.append(
            ToolError(
                schema=TOOL_ERROR_SCHEMA,
                run_id=ctx.run_id,
                env=ctx.env,
                tool=NAME,
                kind=kind,
                service=_infer_log_service(line),
                region=ctx.region,
                message=line.strip()[:300],
                raw_ref=f"raw/prowler/{log_path.name}#{lineno}",
            )
        )
    return errors


def _extract_resource_fields(rec: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
    resources = rec.get("resources") or []
    res0 = resources[0] if isinstance(resources, list) and resources else None
    if not isinstance(res0, dict):
        return None, None, None

    res_region = res0.get("region") if isinstance(res0.get("region"), str) and res0.get("region") else None
    uid = res0.get("uid") if isinstance(res0.get("uid"), str) and res0.get("uid") else None
    name = res0.get("name") if isinstance(res0.get("name"), str) and res0.get("name") else None
    meta = ((res0.get("data") or {}).get("metadata") or {})
    meta_arn = meta.get("arn") if isinstance(meta, dict) and isinstance(meta.get("arn"), str) else None

    if uid and uid.startswith("arn:"):
        resource_arn = uid
    elif meta_arn and meta_arn.startswith("arn:"):
        resource_arn = meta_arn
    else:
        resource_arn = None

    if name:
        resource_id = name
    elif uid and not uid.startswith("arn:"):
        resource_id = uid
    else:
        resource_id = None

    return res_region, resource_arn, resource_id


def normalize_with_stats(
    raw_dir: Path | str,
    ctx: ScanContext,
) -> tuple[list[Finding], list[ToolError], int]:
    """Pure normalization of raw_dir into normalized records plus dropped non-binary count."""
    rdir = Path(raw_dir)
    ocsf_candidates = [rdir / "prowler.ocsf.json"] if (rdir / "prowler.ocsf.json").is_file() else sorted(rdir.glob("*.ocsf.json"))

    findings: list[Finding] = []
    dropped_non_binary = 0

    for ocsf_path in ocsf_candidates:
        records = json.loads(ocsf_path.read_text(encoding="utf-8"))
        if not isinstance(records, list):
            continue
        for idx, rec in enumerate(records):
            if not isinstance(rec, dict):
                continue
            status = str(rec.get("status_code", "")).upper()
            if status not in ("FAIL", "PASS"):
                dropped_non_binary += 1
                continue

            rule_id = (
                (rec.get("metadata") or {}).get("event_code")
                or ((rec.get("finding_info") or {}).get("analytic") or {}).get("uid")
                or ""
            )
            account_id = (
                ((rec.get("cloud") or {}).get("account") or {}).get("uid")
                or (rec.get("unmapped") or {}).get("provider_uid")
                or ctx.account_id
            )
            res_region, resource_arn, resource_id = _extract_resource_fields(rec)
            region = (rec.get("cloud") or {}).get("region") or res_region or ctx.region

            findings.append(
                Finding(
                    schema=FINDING_SCHEMA,
                    run_id=ctx.run_id,
                    env=ctx.env,
                    tool=NAME,
                    track=TRACK,
                    rule_id=str(rule_id),
                    status=status,
                    account_id=str(account_id) if account_id else None,
                    region=str(region) if region else None,
                    resource_arn=resource_arn,
                    resource_id=resource_id,
                    tf_address=None,
                    raw_ref=f"raw/prowler/{ocsf_path.name}#{idx}",
                )
            )

    errors = _parse_log_errors(rdir / "prowler.log", ctx)
    return findings, errors, dropped_non_binary


def normalize(raw_dir: Path | str, ctx: ScanContext) -> tuple[list[Finding], list[ToolError]]:
    """Pure normalize(raw_dir, ctx) -> (findings, errors)."""
    findings, errors, _ = normalize_with_stats(raw_dir, ctx)
    return findings, errors
