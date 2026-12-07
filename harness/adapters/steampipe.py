"""Steampipe v2.5.1 + Powerpipe v1.6.0 runtime adapter (via WSL2)."""
from __future__ import annotations

import json
import os
import re
import shlex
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

NAME = "steampipe"
TRACK = "runtime"
GROUP = 2
PINNED_VERSION = "2.5.1"
POLICY_FILE = "policies/scoutsuite.json"
MOD_DIR = "$HOME/.local/cloudsecbench-tools/pp-aws-compliance"
BENCHMARK = "aws_compliance.benchmark.all_controls"
SUCCESS_EXIT_CODES = frozenset({0, 1, 2})

_VERSION_RE = re.compile(r"(\d+\.\d+\.\d+)")
_CONTROL_PREFIX = "aws_compliance.control."
_GLOBAL_SERVICES = frozenset({"iam", "s3", "route53", "cloudfront"})
_WSLENV_VARS = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
)
_KNOWN_SERVICE_RE = re.compile(
    r"\b(s3|ec2|iam|kms|sns|sqs|cloudtrail|cloudwatch|config|ecr|eks|elb|elbv2|"
    r"glacier|rds|redshift|ses|sts|logs|acm|cloudformation|lightsail|athena|"
    r"shield|inspector2|macie2|backup|glue|lambda|apigateway|dynamodb|accessanalyzer|"
    r"directconnect|emr|efs|elasticache|cloudfront|route53|secretsmanager|vpc)\b"
)


def installed_version(*, runner: Callable[..., Any] = subprocess.run) -> str:
    """Return the installed Steampipe version string from WSL2 or raise StepFailedError."""
    try:
        proc = runner(
            ["wsl", "bash", "-lc", 'export PATH="$HOME/.local/bin:$PATH"; steampipe --version'],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise StepFailedError(f"Failed to invoke steampipe --version: {exc}") from exc

    output = f"{proc.stdout or ''}\n{proc.stderr or ''}"
    match = _VERSION_RE.search(output)
    if proc.returncode != 0 or not match:
        raise StepFailedError(
            f"Could not determine installed Steampipe version (rc={proc.returncode}): {output.strip()}"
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


def _to_wsl_path(path: Path) -> str:
    resolved = path.resolve() if not path.is_absolute() else path
    posix = resolved.as_posix()
    if len(posix) >= 2 and posix[1] == ":" and posix[0].isalpha():
        return f"/mnt/{posix[0].lower()}{posix[2:]}"
    return posix


def _merge_wslenv(existing: str | None) -> str:
    parts = [p for p in (existing or "").split(":") if p]
    for var in _WSLENV_VARS:
        if var not in parts:
            parts.append(var)
    return ":".join(parts)


def _build_command(ctx: ScanContext) -> list[str]:
    wsl_out = _to_wsl_path(ctx.raw_dir / "powerpipe.json")
    quoted_region = shlex.quote(ctx.region)
    quoted_out = shlex.quote(wsl_out)
    script = (
        "set -e; "
        'export PATH="$HOME/.local/bin:$PATH"; '
        "mkdir -p ~/.steampipe/config; "
        f'printf \'connection "aws" {{\\n  plugin = "aws"\\n  regions = ["%s"]\\n}}\\n\' {quoted_region} > ~/.steampipe/config/aws.spc; '
        "steampipe service stop >/dev/null 2>&1 || true; steampipe service start >/dev/null; "
        "trap 'steampipe service stop >/dev/null 2>&1 || true' EXIT; "
        f"cd {MOD_DIR} && "
        f"powerpipe benchmark run {BENCHMARK} --export={quoted_out} --output=none"
    )
    return ["wsl", "bash", "-lc", script]


def run(
    ctx: ScanContext,
    *,
    runner: Callable[..., Any] = subprocess.run,
    version_fn: Callable[[], str] | None = None,
    env_override: Mapping[str, str] | None = None,
    timeout_seconds: int = 1800,
) -> RunResult:
    """Execute Steampipe + Powerpipe into ctx.raw_dir; refuses version mismatch, turns crashes into ToolError."""
    actual_version = (version_fn or installed_version)()
    if actual_version != PINNED_VERSION:
        raise StepFailedError(
            f"Steampipe version mismatch: installed {actual_version!r}, expected {PINNED_VERSION!r}"
        )

    ctx.raw_dir.mkdir(parents=True, exist_ok=True)
    cmd = _build_command(ctx)
    proc_env = dict(os.environ)
    if env_override is not None:
        proc_env.update(env_override)
    elif ctx.aws_profile:
        proc_env.update(_export_profile_creds(ctx.aws_profile, ctx.region))
    proc_env["WSLENV"] = _merge_wslenv(proc_env.get("WSLENV"))

    log_path = ctx.raw_dir / "steampipe.log"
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
            message=f"Steampipe/Powerpipe timed out after {timeout_seconds}s",
            raw_ref="raw/steampipe/steampipe.log#1",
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
            message=f"Failed to launch Steampipe/Powerpipe: {exc}",
            raw_ref="raw/steampipe/steampipe.log#1",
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
    export_missing = proc.returncode in (1, 2) and not (ctx.raw_dir / "powerpipe.json").is_file()
    if proc.returncode not in SUCCESS_EXIT_CODES or export_missing:
        msg = (
            f"Steampipe/Powerpipe exited with code {proc.returncode} without writing powerpipe.json"
            if export_missing
            else f"Steampipe/Powerpipe exited with unexpected code {proc.returncode}"
        )
        errors = (
            ToolError(
                schema=TOOL_ERROR_SCHEMA,
                run_id=ctx.run_id,
                env=ctx.env,
                tool=NAME,
                kind="crash",
                service="*",
                region=ctx.region,
                message=msg,
                raw_ref="raw/steampipe/steampipe.log#1",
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
    if "accessdenied" in lower or "access denied" in lower or "unauthorizedoperation" in lower or "not authorized" in lower:
        return "access_denied"
    if "throttl" in lower or "rate exceeded" in lower or "too many requests" in lower:
        return "throttled"
    if "timed out" in lower or "read timeout" in lower or "connect timeout" in lower:
        return "timeout"
    return default


def _infer_service(text: str, rule_id: str = "") -> str:
    m = _KNOWN_SERVICE_RE.search(text.lower())
    if m:
        svc = m.group(1).lower()
        return "access-analyzer" if svc == "accessanalyzer" else svc
    prefix = rule_id.split("_", 1)[0].lower() if rule_id else ""
    if prefix in ("s3", "ec2", "iam", "kms", "sns", "sqs", "cloudtrail", "cloudwatch", "config", "ecr", "elb", "ebs", "vpc"):
        return prefix
    return "*"


def _iter_controls(node: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for ctrl in node.get("controls") or []:
        if isinstance(ctrl, dict):
            out.append(ctrl)
    for grp in node.get("groups") or []:
        if isinstance(grp, dict):
            out.extend(_iter_controls(grp))
    return out


def _extract_resource_fields(
    resource: str | None,
    dim_region: str | None,
    ctx_region: str,
) -> tuple[str, str | None, str | None]:
    res = resource.strip() if isinstance(resource, str) and resource.strip() else None
    if res and res.startswith("arn:"):
        parts = res.split(":")
        svc = parts[2] if len(parts) > 2 else ""
        arn_region = parts[3] if len(parts) > 3 and parts[3] else None
        region = dim_region or arn_region or ("global" if svc in _GLOBAL_SERVICES else ctx_region)
        # Account pseudo-ARNs emitted by Powerpipe (e.g. arn:aws:::123456789012 or arn:aws::ap-southeast-2:123456789012)
        if svc == "":
            return region, None, None
        tail = parts[-1] if parts[-1] else ""
        resource_id = tail.rsplit("/", 1)[-1] if "/" in tail else (tail or None)
        return region, res, resource_id

    region = dim_region or ctx_region
    return region, None, res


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
                service=_infer_service(line),
                region=ctx.region,
                message=line.strip()[:300],
                raw_ref=f"raw/steampipe/{log_path.name}#{lineno}",
            )
        )
    return errors


def normalize_with_stats(
    raw_dir: Path | str,
    ctx: ScanContext,
) -> tuple[list[Finding], list[ToolError], int]:
    """Pure normalization of raw_dir into normalized records plus dropped non-binary count."""
    rdir = Path(raw_dir)
    json_files = [rdir / "powerpipe.json"] if (rdir / "powerpipe.json").is_file() else sorted(rdir.glob("*.json"))

    findings: list[Finding] = []
    errors: list[ToolError] = []
    dropped_non_binary = 0

    for jpath in json_files:
        text = jpath.read_text(encoding="utf-8").strip()
        if not text:
            continue
        data = json.loads(text)
        if not isinstance(data, dict):
            continue

        for ctrl in _iter_controls(data):
            raw_cid = str(ctrl.get("control_id") or "")
            rule_id = raw_cid[len(_CONTROL_PREFIX):] if raw_cid.startswith(_CONTROL_PREFIX) else raw_cid
            if not rule_id:
                continue
            for idx, rec in enumerate(ctrl.get("results") or []):
                if not isinstance(rec, dict):
                    continue
                dims = {
                    str(d.get("key")): str(d.get("value"))
                    for d in (rec.get("dimensions") or [])
                    if isinstance(d, dict) and d.get("key") is not None and d.get("value") is not None
                }
                dim_region = dims.get("region")
                if dim_region and dim_region.lower() not in (ctx.region.lower(), "global"):
                    continue

                raw_status = str(rec.get("status") or "").lower()
                account_id = dims.get("account_id") or ctx.account_id
                region, resource_arn, resource_id = _extract_resource_fields(
                    rec.get("resource"), dim_region, ctx.region
                )
                raw_ref = f"raw/steampipe/{jpath.name}#{rule_id}[{idx}]"

                if raw_status == "alarm":
                    status = "FAIL"
                elif raw_status == "ok":
                    status = "PASS"
                elif raw_status == "error":
                    msg = str(rec.get("reason") or "Control evaluation error").strip()
                    errors.append(
                        ToolError(
                            schema=TOOL_ERROR_SCHEMA,
                            run_id=ctx.run_id,
                            env=ctx.env,
                            tool=NAME,
                            kind=_infer_error_kind(msg, default="other") or "other",
                            service=_infer_service(msg, rule_id),
                            region=region,
                            message=msg[:300],
                            raw_ref=raw_ref,
                        )
                    )
                    continue
                else:
                    dropped_non_binary += 1
                    continue

                findings.append(
                    Finding(
                        schema=FINDING_SCHEMA,
                        run_id=ctx.run_id,
                        env=ctx.env,
                        tool=NAME,
                        track=TRACK,
                        rule_id=rule_id,
                        status=status,
                        account_id=str(account_id) if account_id else None,
                        region=region,
                        resource_arn=resource_arn,
                        resource_id=resource_id,
                        tf_address=None,
                        raw_ref=raw_ref,
                    )
                )

    errors.extend(_parse_log_errors(rdir / "steampipe.log", ctx))
    return findings, errors, dropped_non_binary


def normalize(raw_dir: Path | str, ctx: ScanContext) -> tuple[list[Finding], list[ToolError]]:
    """Pure normalize(raw_dir, ctx) -> (findings, errors)."""
    findings, errors, _ = normalize_with_stats(raw_dir, ctx)
    return findings, errors
