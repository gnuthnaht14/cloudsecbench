"""Checkov 3.4.11 IaC adapter (Terraform plan JSON)."""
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

NAME = "checkov"
TRACK = "iac"
GROUP = 1
PINNED_VERSION = "3.4.11"
POLICY_FILE: str | None = None
SUCCESS_EXIT_CODES = frozenset({0, 1})

_VERSION_RE = re.compile(r"(\d+\.\d+\.\d+)")


def _checkov_cmd_prefix() -> list[str]:
    venv_py = Path.home() / "AppData" / "Roaming" / "uv" / "tools" / "checkov" / "Scripts" / "python.exe"
    if venv_py.is_file():
        return [str(venv_py), "-m", "checkov.main"]
    return ["checkov"]


def installed_version(*, runner: Callable[..., Any] = subprocess.run) -> str:
    """Return the installed Checkov version string or raise StepFailedError."""
    try:
        proc = runner(
            [*_checkov_cmd_prefix(), "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise StepFailedError(f"Failed to invoke checkov --version: {exc}") from exc

    output = f"{proc.stdout or ''}\n{proc.stderr or ''}"
    match = _VERSION_RE.search(output)
    if proc.returncode != 0 or not match:
        raise StepFailedError(
            f"Could not determine installed Checkov version (rc={proc.returncode}): {output.strip()}"
        )
    return match.group(1)


def _build_command(ctx: ScanContext) -> list[str]:
    return [
        *_checkov_cmd_prefix(),
        "-f",
        str(ctx.plan_json),
        "--framework",
        "terraform_plan",
        "-o",
        "json",
        "--output-file-path",
        str(ctx.raw_dir),
        "--quiet",
    ]


def run(
    ctx: ScanContext,
    *,
    runner: Callable[..., Any] = subprocess.run,
    version_fn: Callable[[], str] | None = None,
    env_override: Mapping[str, str] | None = None,
    timeout_seconds: int = 1800,
) -> RunResult:
    """Execute Checkov against ctx.plan_json into ctx.raw_dir."""
    actual_version = (version_fn or installed_version)()
    if actual_version != PINNED_VERSION:
        raise StepFailedError(
            f"Checkov version mismatch: installed {actual_version!r}, expected {PINNED_VERSION!r}"
        )
    if ctx.plan_json is None:
        raise StepFailedError("Checkov requires ctx.plan_json")

    ctx.raw_dir.mkdir(parents=True, exist_ok=True)
    cmd = _build_command(ctx)
    proc_env = dict(os.environ)
    proc_env.setdefault("BC_SKIP_MAPPING", "TRUE")
    if env_override is not None:
        proc_env.update(env_override)

    log_path = ctx.raw_dir / "checkov.log"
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
            region=None,
            message=f"Checkov timed out after {timeout_seconds}s",
            raw_ref="raw/checkov/checkov.log#1",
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
            region=None,
            message=f"Failed to launch Checkov: {exc}",
            raw_ref="raw/checkov/checkov.log#1",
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
                region=None,
                message=f"Checkov exited with unexpected code {proc.returncode}",
                raw_ref="raw/checkov/checkov.log#1",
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


def normalize_with_stats(
    raw_dir: Path | str,
    ctx: ScanContext,
) -> tuple[list[Finding], list[ToolError], int]:
    """Pure normalization of Checkov raw_dir into IaC Finding records."""
    rdir = Path(raw_dir)
    json_files = [rdir / "results_json.json"] if (rdir / "results_json.json").is_file() else sorted(rdir.glob("*.json"))

    findings: list[Finding] = []
    errors: list[ToolError] = []
    dropped_non_binary = 0

    for jpath in json_files:
        text = jpath.read_text(encoding="utf-8").strip()
        if not text:
            continue
        payload = json.loads(text)
        blocks = payload if isinstance(payload, list) else [payload]

        for b_idx, block in enumerate(blocks):
            if not isinstance(block, dict):
                continue
            results = block.get("results") or {}
            if not isinstance(results, dict):
                continue
            dropped_non_binary += len(results.get("skipped_checks") or [])

            for section, status in (("failed_checks", "FAIL"), ("passed_checks", "PASS")):
                checks = results.get(section) or []
                if not isinstance(checks, list):
                    continue
                for c_idx, item in enumerate(checks):
                    if not isinstance(item, dict):
                        continue
                    rule_id = str(item.get("check_id") or "").strip()
                    tf_addr = str(item.get("resource_address") or item.get("resource") or "").strip()
                    if not rule_id or not tf_addr:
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
                            account_id=None,
                            region=None,
                            resource_arn=None,
                            resource_id=None,
                            tf_address=tf_addr,
                            raw_ref=f"raw/checkov/{jpath.name}#{b_idx}.{section}[{c_idx}]",
                        )
                    )

    return findings, errors, dropped_non_binary


def normalize(raw_dir: Path | str, ctx: ScanContext) -> tuple[list[Finding], list[ToolError]]:
    """Pure normalize(raw_dir, ctx) -> (findings, errors)."""
    findings, errors, _ = normalize_with_stats(raw_dir, ctx)
    return findings, errors
