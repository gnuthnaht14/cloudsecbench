"""ScoutSuite 5.14.0 runtime adapter."""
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

NAME = "scoutsuite"
TRACK = "runtime"
GROUP = 1
PINNED_VERSION = "5.14.0"
POLICY_FILE = "policies/scoutsuite.json"
COMMAND = [
    "scout",
    "aws",
    "--regions",
    "{region}",
    "--report-dir",
    "{raw_dir}",
    "--no-browser",
    "--force",
]
SUCCESS_EXIT_CODES = frozenset({0, 200})

_VERSION_RE = re.compile(r"(\d+\.\d+\.\d+)")
_GLOBAL_SERVICES = frozenset({"iam", "s3", "route53", "cloudfront"})
_RESOURCE_CONTAINER_KEYS = frozenset(
    {
        "buckets",
        "roles",
        "users",
        "groups",
        "policies",
        "security_groups",
        "instances",
        "volumes",
        "snapshots",
        "images",
        "trails",
        "alarms",
        "keys",
        "elbs",
        "topics",
        "queues",
        "identities",
        "network_acls",
        "subnets",
        "vpcs",
        "lbs",
        "clusters",
        "domains",
        "repositories",
        "stacks",
    }
)
_SUBDETAIL_STOP_KEYS = frozenset(
    {
        "rules",
        "policy",
        "policies",
        "inline_policies",
        "assume_role_policy",
        "PolicyDocument",
        "Statement",
        "listeners",
        "grantees",
        "AccessKeys",
    }
)
_AWS_ID_PREFIXES = ("sg-", "i-", "vol-", "snap-", "vpc-", "subnet-", "acl-", "ami-")
_ERR_FOR_SERVICE_RE = re.compile(r"\bfor\s+the\s+([a-z0-9]+)\s+service\b", re.IGNORECASE)
_LOG_KNOWN_SERVICE_RE = re.compile(
    r"\b(s3|ec2|iam|kms|sns|sqs|cloudtrail|cloudwatch|config|ecr|eks|elb|elbv2|"
    r"glacier|rds|redshift|ses|sts|logs|acm|cloudformation|lightsail|athena|"
    r"shield|inspector2|macie2|backup|glue|lambda|apigateway|dynamodb|"
    r"directconnect|emr|efs|elasticache|cloudfront|route53|secretsmanager|vpc)\b"
)


def installed_version(*, runner: Callable[..., Any] = subprocess.run) -> str:
    """Return the installed ScoutSuite version string or raise StepFailedError."""
    try:
        proc = runner(
            ["scout", "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise StepFailedError(f"Failed to invoke scout --version: {exc}") from exc

    output = f"{proc.stdout or ''}\n{proc.stderr or ''}"
    match = _VERSION_RE.search(output)
    if proc.returncode != 0 or not match:
        raise StepFailedError(
            f"Could not determine installed ScoutSuite version (rc={proc.returncode}): {output.strip()}"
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
    """Execute ScoutSuite into ctx.raw_dir; refuses version mismatch, turns crashes into ToolError."""
    actual_version = (version_fn or installed_version)()
    if actual_version != PINNED_VERSION:
        raise StepFailedError(
            f"ScoutSuite version mismatch: installed {actual_version!r}, expected {PINNED_VERSION!r}"
        )

    ctx.raw_dir.mkdir(parents=True, exist_ok=True)
    cmd = _build_command(ctx)
    proc_env = dict(os.environ)
    if env_override is not None:
        proc_env.update(env_override)
    elif ctx.aws_profile:
        proc_env.update(_export_profile_creds(ctx.aws_profile, ctx.region))

    log_path = ctx.raw_dir / "scoutsuite.log"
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
            message=f"ScoutSuite timed out after {timeout_seconds}s",
            raw_ref="raw/scoutsuite/scoutsuite.log#1",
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
            message=f"Failed to launch ScoutSuite: {exc}",
            raw_ref="raw/scoutsuite/scoutsuite.log#1",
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
                message=f"ScoutSuite exited with unexpected code {proc.returncode}",
                raw_ref="raw/scoutsuite/scoutsuite.log#1",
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


def _infer_error_kind(text: str, *, default: str | None = None) -> str | None:
    lower = text.lower()
    if "accessdenied" in lower or "access denied" in lower or "unauthorizedoperation" in lower:
        return "access_denied"
    if "throttl" in lower or "rate exceeded" in lower or "too many requests" in lower:
        return "throttled"
    if "timed out" in lower or "read timeout" in lower or "connect timeout" in lower:
        return "timeout"
    return default


def _infer_error_service(text: str, file_field: str | None = None) -> str:
    m = _ERR_FOR_SERVICE_RE.search(text)
    if m:
        return m.group(1).lower()
    if file_field:
        stem = Path(file_field).stem.lower()
        if stem and stem not in ("utils", "base", "aws", "facade"):
            return stem
    m2 = _LOG_KNOWN_SERVICE_RE.search(text.lower())
    if m2:
        return m2.group(1).lower()
    return "*"


def _find_result_files(rdir: Path) -> list[Path]:
    sub = rdir / "scoutsuite-results"
    if sub.is_dir():
        found = sorted(sub.glob("scoutsuite_results_*.js"))
        if found:
            return found
    return sorted(rdir.glob("scoutsuite_results_*.js"))


def _find_error_files(rdir: Path) -> list[Path]:
    sub = rdir / "scoutsuite-results"
    if sub.is_dir():
        found = sorted(sub.glob("scoutsuite_errors_*.json"))
        if found:
            return found
    return sorted(rdir.glob("scoutsuite_errors_*.json"))


def _parse_scoutsuite_js(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    brace_idx = raw.find("{")
    if brace_idx < 0:
        return {}
    return json.loads(raw[brace_idx:])


def _extract_item_fields(
    services: dict[str, Any],
    svc: str,
    item_path: str,
    ctx_region: str,
) -> tuple[str, str | None, str | None]:
    parts = item_path.split(".")
    cur: Any = services
    found_region: str | None = None
    res_key: str | None = None
    res_obj: dict[str, Any] | None = None
    stop_containers = False

    for i, part in enumerate(parts):
        if part == "regions" and i + 1 < len(parts):
            found_region = parts[i + 1]
        if (
            not stop_containers
            and part in _RESOURCE_CONTAINER_KEYS
            and i + 1 < len(parts)
            and isinstance(cur, dict)
            and isinstance(cur.get(part), dict)
        ):
            container = cur[part]
            cand_key = parts[i + 1]
            cand_obj = container.get(cand_key)
            if isinstance(cand_obj, dict):
                res_key = cand_key
                res_obj = cand_obj
        if i > 0 and part in _SUBDETAIL_STOP_KEYS:
            stop_containers = True
        cur = cur.get(part) if isinstance(cur, dict) else None

    if found_region:
        region = found_region
    elif svc in _GLOBAL_SERVICES:
        region = "global"
    else:
        region = ctx_region

    if res_obj is None:
        return region, None, None

    arn_val = res_obj.get("arn") or res_obj.get("Arn")
    resource_arn = arn_val if isinstance(arn_val, str) and arn_val.startswith("arn:") else None

    id_val = res_obj.get("id") if isinstance(res_obj.get("id"), str) and res_obj.get("id") else None
    name_val = res_obj.get("name") if isinstance(res_obj.get("name"), str) and res_obj.get("name") else None

    if id_val and id_val.startswith(_AWS_ID_PREFIXES):
        resource_id = id_val
    elif name_val:
        resource_id = name_val
    elif id_val:
        resource_id = id_val
    else:
        resource_id = res_key

    return region, resource_arn, resource_id


def _parse_errors_json(err_path: Path, rdir: Path, ctx: ScanContext) -> list[ToolError]:
    try:
        entries = json.loads(err_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(entries, list):
        return []

    rel = err_path.relative_to(rdir).as_posix()
    errors: list[ToolError] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue
        exc_msg = str(entry.get("exception") or entry.get("message") or "").strip()
        if not exc_msg:
            continue
        file_field = entry.get("file") if isinstance(entry.get("file"), str) else None
        kind = _infer_error_kind(exc_msg, default="other") or "other"
        service = _infer_error_service(exc_msg, file_field)
        errors.append(
            ToolError(
                schema=TOOL_ERROR_SCHEMA,
                run_id=ctx.run_id,
                env=ctx.env,
                tool=NAME,
                kind=kind,
                service=service,
                region=ctx.region,
                message=exc_msg[:300],
                raw_ref=f"raw/scoutsuite/{rel}#{idx}",
            )
        )
    return errors


def _parse_log_errors(log_path: Path, ctx: ScanContext) -> list[ToolError]:
    if not log_path.is_file():
        return []
    errors: list[ToolError] = []
    for lineno, line in enumerate(log_path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        kind = _infer_error_kind(line, default=None)
        if kind is None:
            continue
        errors.append(
            ToolError(
                schema=TOOL_ERROR_SCHEMA,
                run_id=ctx.run_id,
                env=ctx.env,
                tool=NAME,
                kind=kind,
                service=_infer_error_service(line),
                region=ctx.region,
                message=line.strip()[:300],
                raw_ref=f"raw/scoutsuite/{log_path.name}#{lineno}",
            )
        )
    return errors


def normalize_with_stats(
    raw_dir: Path | str,
    ctx: ScanContext,
) -> tuple[list[Finding], list[ToolError], int]:
    """Pure normalization of raw_dir into normalized records plus dropped non-binary count."""
    rdir = Path(raw_dir)
    findings: list[Finding] = []

    for res_path in _find_result_files(rdir):
        data = _parse_scoutsuite_js(res_path)
        if not isinstance(data, dict):
            continue
        account_id = str(data.get("account_id") or ctx.account_id or "") or None
        services = data.get("services") or {}
        if not isinstance(services, dict):
            continue
        rel = res_path.relative_to(rdir).as_posix()

        for svc, svc_data in sorted(services.items()):
            if not isinstance(svc_data, dict):
                continue
            svc_findings = svc_data.get("findings") or {}
            if not isinstance(svc_findings, dict):
                continue
            for rule_id, f_data in sorted(svc_findings.items()):
                if not isinstance(f_data, dict):
                    continue
                items = f_data.get("items") or []
                if not isinstance(items, list):
                    continue
                for idx, item_path in enumerate(items):
                    if not isinstance(item_path, str) or not item_path.strip():
                        continue
                    region, resource_arn, resource_id = _extract_item_fields(
                        services, svc, item_path, ctx.region
                    )
                    findings.append(
                        Finding(
                            schema=FINDING_SCHEMA,
                            run_id=ctx.run_id,
                            env=ctx.env,
                            tool=NAME,
                            track=TRACK,
                            rule_id=str(rule_id),
                            status="FAIL",
                            account_id=account_id,
                            region=region,
                            resource_arn=resource_arn,
                            resource_id=resource_id,
                            tf_address=None,
                            raw_ref=f"raw/scoutsuite/{rel}#{svc}.{rule_id}[{idx}]",
                        )
                    )

    errors: list[ToolError] = []
    for err_path in _find_error_files(rdir):
        errors.extend(_parse_errors_json(err_path, rdir, ctx))
    errors.extend(_parse_log_errors(rdir / "scoutsuite.log", ctx))

    return findings, errors, 0


def normalize(raw_dir: Path | str, ctx: ScanContext) -> tuple[list[Finding], list[ToolError]]:
    """Pure normalize(raw_dir, ctx) -> (findings, errors)."""
    findings, errors, _ = normalize_with_stats(raw_dir, ctx)
    return findings, errors
