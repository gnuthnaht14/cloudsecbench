"""Trivy 0.76.2 IaC adapter (Terraform plan JSON)."""
from __future__ import annotations

import hashlib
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

NAME = "trivy"
TRACK = "iac"
GROUP = 1
PINNED_VERSION = "0.76.2"
POLICY_FILE: str | None = None
SUCCESS_EXIT_CODES = frozenset({0})

_VERSION_RE = re.compile(r"(\d+\.\d+\.\d+)")
_TRIVY_MOD_RES_RE = re.compile(r"^([a-z0-9_]+)\.(.+)_([0-9a-f]{32})$")
_TRIVY_ROOT_RES_RE = re.compile(r"^([a-z0-9_]+)\.(.+)$")


def _trivy_exe() -> str:
    candidate = Path.home() / ".local" / "bin" / "trivy.exe"
    if candidate.is_file():
        return str(candidate)
    return "trivy"


def installed_version(*, runner: Callable[..., Any] = subprocess.run) -> str:
    """Return the installed Trivy version string or raise StepFailedError."""
    try:
        proc = runner(
            [_trivy_exe(), "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise StepFailedError(f"Failed to invoke trivy --version: {exc}") from exc

    output = f"{proc.stdout or ''}\n{proc.stderr or ''}"
    match = _VERSION_RE.search(output)
    if proc.returncode != 0 or not match:
        raise StepFailedError(
            f"Could not determine installed Trivy version (rc={proc.returncode}): {output.strip()}"
        )
    return match.group(1)


def _scrub_nulls_in_lists(obj: Any) -> Any:
    if isinstance(obj, list):
        return [_scrub_nulls_in_lists(x) for x in obj if x is not None]
    if isinstance(obj, dict):
        return {k: _scrub_nulls_in_lists(v) for k, v in obj.items()}
    return obj


def _write_scrubbed_plan(src: Path, dst: Path) -> Path:
    doc = json.loads(src.read_text(encoding="utf-8"))
    dst.write_text(json.dumps(_scrub_nulls_in_lists(doc)), encoding="utf-8")
    return dst


def _build_command(ctx: ScanContext, plan_input: Path) -> list[str]:
    return [
        _trivy_exe(),
        "config",
        "--skip-check-update",
        "--include-non-failures",
        str(plan_input),
        "--format",
        "json",
        "--output",
        str(ctx.raw_dir / "trivy.json"),
    ]


def run(
    ctx: ScanContext,
    *,
    runner: Callable[..., Any] = subprocess.run,
    version_fn: Callable[[], str] | None = None,
    env_override: Mapping[str, str] | None = None,
    timeout_seconds: int = 1800,
) -> RunResult:
    """Execute Trivy against a list-null-scrubbed copy of ctx.plan_json into ctx.raw_dir."""
    actual_version = (version_fn or installed_version)()
    if actual_version != PINNED_VERSION:
        raise StepFailedError(
            f"Trivy version mismatch: installed {actual_version!r}, expected {PINNED_VERSION!r}"
        )
    if ctx.plan_json is None:
        raise StepFailedError("Trivy requires ctx.plan_json")

    ctx.raw_dir.mkdir(parents=True, exist_ok=True)
    scrubbed_plan = _write_scrubbed_plan(ctx.plan_json, ctx.raw_dir / "plan_scrubbed.json")
    cmd = _build_command(ctx, scrubbed_plan)
    proc_env = dict(os.environ)
    if env_override is not None:
        proc_env.update(env_override)

    log_path = ctx.raw_dir / "trivy.log"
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
            message=f"Trivy timed out after {timeout_seconds}s",
            raw_ref="raw/trivy/trivy.log#1",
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
            message=f"Failed to launch Trivy: {exc}",
            raw_ref="raw/trivy/trivy.log#1",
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
                message=f"Trivy exited with unexpected code {proc.returncode}",
                raw_ref="raw/trivy/trivy.log#1",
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


def _walk_plan_modules(mod: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for res in mod.get("resources") or []:
        if isinstance(res, dict):
            items.append(res)
    for child in mod.get("child_modules") or []:
        if isinstance(child, dict):
            items.extend(_walk_plan_modules(child))
    return items


def _build_plan_address_map(
    plan_json: Path | None,
) -> tuple[dict[tuple[str, str, str], str], dict[tuple[str, str], str]]:
    """Map Trivy's <type>.<name>_<md5(module)> / <type>.<name> back to exact plan tf_address."""
    mod_map: dict[tuple[str, str, str], str] = {}
    root_map: dict[tuple[str, str], str] = {}
    if plan_json is None or not plan_json.is_file():
        return mod_map, root_map

    try:
        plan = json.loads(plan_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return mod_map, root_map

    resources: list[dict[str, Any]] = []
    pv_root = (plan.get("planned_values") or {}).get("root_module")
    if isinstance(pv_root, dict):
        resources.extend(_walk_plan_modules(pv_root))
    for rc in plan.get("resource_changes") or []:
        if isinstance(rc, dict):
            resources.append(rc)

    for res in resources:
        addr = res.get("address")
        rtype = res.get("type")
        rname = res.get("name")
        if not (isinstance(addr, str) and isinstance(rtype, str) and isinstance(rname, str)):
            continue
        if res.get("mode") == "data":
            continue
        marker = f"{rtype}.{rname}"
        pos = addr.rfind(marker)
        if pos > 0:
            mod_addr = addr[:pos].rstrip(".")
            mod_hash = hashlib.md5(mod_addr.encode("utf-8")).hexdigest()
            mod_map.setdefault((rtype, rname, mod_hash), addr)
        elif pos == 0:
            root_map.setdefault((rtype, rname), addr)

    return mod_map, root_map


def _resolve_tf_address(
    raw_resource: str,
    mod_map: dict[tuple[str, str, str], str],
    root_map: dict[tuple[str, str], str],
) -> str:
    m_mod = _TRIVY_MOD_RES_RE.match(raw_resource)
    if m_mod:
        key3 = (m_mod.group(1), m_mod.group(2), m_mod.group(3))
        if key3 in mod_map:
            return mod_map[key3]
    m_root = _TRIVY_ROOT_RES_RE.match(raw_resource)
    if m_root:
        key2 = (m_root.group(1), m_root.group(2))
        if key2 in root_map:
            return root_map[key2]
    return raw_resource


def normalize_with_stats(
    raw_dir: Path | str,
    ctx: ScanContext,
) -> tuple[list[Finding], list[ToolError], int]:
    """Pure normalization of Trivy raw_dir into IaC Finding records."""
    rdir = Path(raw_dir)
    if (rdir / "trivy.json").is_file():
        json_files = [rdir / "trivy.json"]
    else:
        json_files = [p for p in sorted(rdir.glob("*.json")) if p.name != "plan_scrubbed.json"]

    mod_map, root_map = _build_plan_address_map(ctx.plan_json)
    findings: list[Finding] = []
    errors: list[ToolError] = []
    dropped_non_binary = 0

    for jpath in json_files:
        text = jpath.read_text(encoding="utf-8").strip()
        if not text:
            continue
        doc = json.loads(text)
        if not isinstance(doc, dict):
            continue
        for r_idx, res in enumerate(doc.get("Results") or []):
            if not isinstance(res, dict):
                continue
            for m_idx, m in enumerate(res.get("Misconfigurations") or []):
                if not isinstance(m, dict):
                    continue
                raw_status = str(m.get("Status") or "").upper()
                if raw_status not in ("FAIL", "PASS"):
                    dropped_non_binary += 1
                    continue
                raw_res = str(((m.get("CauseMetadata") or {}).get("Resource")) or "").strip()
                if not raw_res:
                    dropped_non_binary += 1
                    continue
                rule_id = str(m.get("ID") or m.get("AVDID") or "").strip()
                if not rule_id:
                    dropped_non_binary += 1
                    continue
                tf_addr = _resolve_tf_address(raw_res, mod_map, root_map)
                findings.append(
                    Finding(
                        schema=FINDING_SCHEMA,
                        run_id=ctx.run_id,
                        env=ctx.env,
                        tool=NAME,
                        track=TRACK,
                        rule_id=rule_id,
                        status=raw_status,
                        account_id=None,
                        region=None,
                        resource_arn=None,
                        resource_id=None,
                        tf_address=tf_addr,
                        raw_ref=f"raw/trivy/{jpath.name}#Results[{r_idx}].Misconfigurations[{m_idx}]",
                    )
                )

    return findings, errors, dropped_non_binary


def normalize(raw_dir: Path | str, ctx: ScanContext) -> tuple[list[Finding], list[ToolError]]:
    """Pure normalize(raw_dir, ctx) -> (findings, errors)."""
    findings, errors, _ = normalize_with_stats(raw_dir, ctx)
    return findings, errors
