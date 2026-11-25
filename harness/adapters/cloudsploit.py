"""CloudSploit runtime adapter (via WSL2)."""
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

NAME = "cloudsploit"
TRACK = "runtime"
GROUP = 2
PINNED_VERSION = "cf9cd42d"
POLICY_FILE = "policies/scoutsuite.json"
CLOUDSPLOIT_DIR = "$HOME/.local/cloudsecbench-tools/cloudsploit"
SUCCESS_EXIT_CODES = frozenset({0})

_COMMIT_RE = re.compile(r"\b([0-9a-f]{8})\b", re.IGNORECASE)
_WSLENV_VARS = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
)
_CATEGORY_SERVICE_MAP = {
    "configservice": "config",
    "cloudtrail": "cloudtrail",
    "cloudwatch": "cloudwatch",
    "ec2": "ec2",
    "ecr": "ecr",
    "elb": "elb",
    "elbv2": "elbv2",
    "glacier": "glacier",
    "iam": "iam",
    "kms": "kms",
    "s3": "s3",
    "ses": "ses",
    "sns": "sns",
    "sqs": "sqs",
    "vpc": "vpc",
    "rds": "rds",
    "redshift": "redshift",
    "acm": "acm",
    "cloudformation": "cloudformation",
    "lightsail": "lightsail",
    "eks": "eks",
    "opensearch": "opensearch",
    "elasticsearch": "es",
}
_LOG_KNOWN_SERVICE_RE = re.compile(
    r"\b(s3|ec2|iam|kms|sns|sqs|cloudtrail|cloudwatch|config|ecr|eks|elb|elbv2|"
    r"glacier|rds|redshift|ses|sts|logs|acm|cloudformation|lightsail|athena|"
    r"shield|inspector2|macie2|backup|glue|lambda|apigateway|dynamodb)\b"
)


def installed_version(*, runner: Callable[..., Any] = subprocess.run) -> str:
    """Return the installed CloudSploit commit hash from WSL2 or raise StepFailedError."""
    try:
        proc = runner(
            ["wsl", "bash", "-lc", f"git -C {CLOUDSPLOIT_DIR} rev-parse --short=8 HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise StepFailedError(f"Failed to invoke git rev-parse for CloudSploit: {exc}") from exc

    output = f"{proc.stdout or ''}\n{proc.stderr or ''}"
    match = _COMMIT_RE.search(output)
    if proc.returncode != 0 or not match:
        raise StepFailedError(
            f"Could not determine installed CloudSploit version (rc={proc.returncode}): {output.strip()}"
        )
    return match.group(1).lower()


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


_AWS_SDK_SHIM_JS = (
    'const AWS=require(process.cwd()+"/node_modules/aws-sdk");'
    'if(typeof AWS.CodeStar!=="function"){'
    'AWS.CodeStar=function(){return new Proxy({},{get:function(){return function(){'
    'var cb=arguments[arguments.length-1];'
    'if(typeof cb==="function"){var e=new Error("AWS.CodeStar unavailable in aws-sdk");e.code="ServiceUnavailable";cb(e);}'
    '};}});};}'
)


def _build_command(ctx: ScanContext) -> list[str]:
    wsl_out = _to_wsl_path(ctx.raw_dir / "cloudsploit.json")
    quoted_out = shlex.quote(wsl_out)
    shim_path = "/tmp/cloudsecbench_cloudsploit_shim.js"
    script = (
        'export PATH="$HOME/.local/node/bin:$HOME/.local/bin:$PATH"; '
        f"cd {CLOUDSPLOIT_DIR} && "
        f"printf '%s\\n' {shlex.quote(_AWS_SDK_SHIM_JS)} > {shim_path} && "
        f"node -r {shim_path} index.js --console=none --json={quoted_out}"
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
    """Execute CloudSploit into ctx.raw_dir; refuses version mismatch, turns crashes into ToolError."""
    actual_version = (version_fn or installed_version)()
    if actual_version != PINNED_VERSION:
        raise StepFailedError(
            f"CloudSploit version mismatch: installed {actual_version!r}, expected {PINNED_VERSION!r}"
        )

    ctx.raw_dir.mkdir(parents=True, exist_ok=True)
    cmd = _build_command(ctx)
    proc_env = dict(os.environ)
    if env_override is not None:
        proc_env.update(env_override)
    elif ctx.aws_profile:
        proc_env.update(_export_profile_creds(ctx.aws_profile, ctx.region))
    proc_env["WSLENV"] = _merge_wslenv(proc_env.get("WSLENV"))

    log_path = ctx.raw_dir / "cloudsploit.log"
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
            message=f"CloudSploit timed out after {timeout_seconds}s",
            raw_ref="raw/cloudsploit/cloudsploit.log#1",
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
            message=f"Failed to launch CloudSploit: {exc}",
            raw_ref="raw/cloudsploit/cloudsploit.log#1",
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
                message=f"CloudSploit exited with unexpected code {proc.returncode}",
                raw_ref="raw/cloudsploit/cloudsploit.log#1",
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


def _infer_service(category: str | None, msg: str = "") -> str:
    if category:
        cat = category.strip().lower()
        if cat in _CATEGORY_SERVICE_MAP:
            return _CATEGORY_SERVICE_MAP[cat]
        if cat.isalnum():
            return cat
    m = _LOG_KNOWN_SERVICE_RE.search(msg.lower())
    if m:
        return m.group(1).lower()
    return "*"


def _extract_resource_fields(raw_resource: Any) -> tuple[str | None, str | None]:
    if not isinstance(raw_resource, str):
        return None, None
    res = raw_resource.strip()
    if not res or res.upper() == "N/A":
        return None, None
    if res.startswith("arn:"):
        tail = res.split(":")[-1]
        resource_id = tail.rsplit("/", 1)[-1] if "/" in tail else (tail or None)
        return res, resource_id
    return None, res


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
                service=_infer_service(None, line),
                region=ctx.region,
                message=line.strip()[:300],
                raw_ref=f"raw/cloudsploit/{log_path.name}#{lineno}",
            )
        )
    return errors


def normalize_with_stats(
    raw_dir: Path | str,
    ctx: ScanContext,
) -> tuple[list[Finding], list[ToolError], int]:
    """Pure normalization of raw_dir into normalized records plus dropped non-binary count."""
    rdir = Path(raw_dir)
    json_files = [rdir / "cloudsploit.json"] if (rdir / "cloudsploit.json").is_file() else sorted(rdir.glob("*.json"))

    findings: list[Finding] = []
    errors: list[ToolError] = []
    dropped_non_binary = 0

    for jpath in json_files:
        text = jpath.read_text(encoding="utf-8").strip()
        if not text:
            continue
        records = json.loads(text)
        if not isinstance(records, list):
            continue

        for idx, rec in enumerate(records):
            if not isinstance(rec, dict):
                continue
            raw_region = str(rec.get("region") or "global").strip()
            norm_region = "global" if raw_region.lower() == "global" else raw_region
            if norm_region.lower() not in (ctx.region.lower(), "global"):
                continue

            raw_status = str(rec.get("status") or "").upper()
            raw_ref = f"raw/cloudsploit/{jpath.name}#{idx}"
            if raw_status == "FAIL":
                status = "FAIL"
            elif raw_status == "OK":
                status = "PASS"
            elif raw_status == "UNKNOWN":
                msg = str(rec.get("message") or rec.get("title") or "Unknown evaluation error").strip()
                errors.append(
                    ToolError(
                        schema=TOOL_ERROR_SCHEMA,
                        run_id=ctx.run_id,
                        env=ctx.env,
                        tool=NAME,
                        kind=_infer_error_kind(msg, default="other") or "other",
                        service=_infer_service(rec.get("category"), msg),
                        region=norm_region,
                        message=msg[:300],
                        raw_ref=raw_ref,
                    )
                )
                continue
            else:
                dropped_non_binary += 1
                continue

            rule_id = str(rec.get("plugin") or rec.get("title") or "").strip()
            if not rule_id:
                continue
            resource_arn, resource_id = _extract_resource_fields(rec.get("resource"))
            findings.append(
                Finding(
                    schema=FINDING_SCHEMA,
                    run_id=ctx.run_id,
                    env=ctx.env,
                    tool=NAME,
                    track=TRACK,
                    rule_id=rule_id,
                    status=status,
                    account_id=ctx.account_id or None,
                    region=norm_region,
                    resource_arn=resource_arn,
                    resource_id=resource_id,
                    tf_address=None,
                    raw_ref=raw_ref,
                )
            )

    errors.extend(_parse_log_errors(rdir / "cloudsploit.log", ctx))
    return findings, errors, dropped_non_binary


def normalize(raw_dir: Path | str, ctx: ScanContext) -> tuple[list[Finding], list[ToolError]]:
    """Pure normalize(raw_dir, ctx) -> (findings, errors)."""
    findings, errors, _ = normalize_with_stats(raw_dir, ctx)
    return findings, errors
