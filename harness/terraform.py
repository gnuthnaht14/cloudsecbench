"""Thin wrappers and state-JSON parsers for Terraform CLI operations."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, Callable, Mapping

from harness.config import ContractError, StepFailedError


def show_json(
    root_dir: Path | str,
    target: str | None = None,
    *,
    runner: Callable[..., Any] = subprocess.run,
) -> dict[str, Any]:
    """Run `terraform show -json [target]` in root_dir and return parsed JSON."""
    cmd = ["terraform", "show", "-json"]
    if target is not None:
        cmd.append(str(target))
    try:
        proc = runner(
            cmd,
            cwd=str(root_dir),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise StepFailedError(f"Failed to invoke terraform: {exc}") from exc

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise StepFailedError(
            f"`{' '.join(cmd)}` exited {proc.returncode}: {detail}"
        )

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise StepFailedError(f"Invalid JSON from `{' '.join(cmd)}`: {exc}") from exc

    if not isinstance(data, dict):
        raise ContractError("terraform show -json output must be a JSON object")
    return data


def _collect_module_resources(module_obj: object, out: dict[str, dict[str, Any]]) -> None:
    if not isinstance(module_obj, dict):
        raise ContractError("Terraform module node must be a mapping")
    resources = module_obj.get("resources", [])
    if not isinstance(resources, list):
        raise ContractError("Terraform module resources must be a list")
    for res in resources:
        if not isinstance(res, dict):
            continue
        mode = res.get("mode", "managed")
        if mode != "managed":
            continue
        address = res.get("address")
        if isinstance(address, str) and address:
            out[address] = res

    children = module_obj.get("child_modules", [])
    if not isinstance(children, list):
        raise ContractError("Terraform child_modules must be a list")
    for child in children:
        _collect_module_resources(child, out)


def extract_state_resources(state_json: object) -> dict[str, dict[str, Any]]:
    """Extract {address: resource_dict} for all managed resources in `terraform show -json`."""
    if not isinstance(state_json, dict):
        raise ContractError("state_json must be a mapping")
    values = state_json.get("values")
    if not isinstance(values, dict):
        raise ContractError("state_json missing 'values' object")
    root_module = values.get("root_module")
    if not isinstance(root_module, dict):
        raise ContractError("state_json missing 'values.root_module' object")

    out: dict[str, dict[str, Any]] = {}
    _collect_module_resources(root_module, out)
    return out


def state_has_resources(root_dir: Path | str) -> bool:
    """Return True if root_dir/terraform.tfstate holds any managed resource instances."""
    state_path = Path(root_dir) / "terraform.tfstate"
    if not state_path.is_file():
        return False
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return True
    for res in state.get("resources", []):
        if isinstance(res, dict) and res.get("mode", "managed") == "managed":
            if res.get("instances"):
                return True
    return False


def _run_tf(
    cmd: list[str],
    root_dir: Path | str,
    *,
    env_vars: Mapping[str, str] | None = None,
    runner: Callable[..., Any] = subprocess.run,
) -> None:
    proc_env = dict(os.environ)
    if env_vars:
        proc_env.update(env_vars)
    try:
        proc = runner(
            cmd,
            cwd=str(root_dir),
            env=proc_env,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise StepFailedError(f"Failed to invoke terraform: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise StepFailedError(f"`{' '.join(cmd)}` exited {proc.returncode}: {detail}")


def plan_to_file(
    root_dir: Path | str,
    plan_file: Path | str,
    *,
    aws_region: str,
    env_name: str,
    run_id: str,
    enabled_findings: list[str],
    env_vars: Mapping[str, str] | None = None,
    runner: Callable[..., Any] = subprocess.run,
) -> None:
    """Run `terraform plan -out=<plan_file>` for the specified findings and tags."""
    cmd = [
        "terraform",
        "plan",
        "-input=false",
        "-no-color",
        f"-out={plan_file}",
        f"-var=aws_region={aws_region}",
        f"-var=env={env_name}",
        f"-var=run_id={run_id}",
        f"-var=enabled_findings={json.dumps(enabled_findings)}",
    ]
    _run_tf(cmd, root_dir, env_vars=env_vars, runner=runner)


def apply_saved_plan(
    root_dir: Path | str,
    plan_file: Path | str,
    *,
    env_vars: Mapping[str, str] | None = None,
    runner: Callable[..., Any] = subprocess.run,
) -> None:
    """Apply a previously saved Terraform plan file."""
    cmd = [
        "terraform",
        "apply",
        "-input=false",
        "-no-color",
        "-auto-approve",
        str(plan_file),
    ]
    _run_tf(cmd, root_dir, env_vars=env_vars, runner=runner)


def destroy(
    root_dir: Path | str,
    *,
    aws_region: str,
    env_name: str,
    run_id: str,
    enabled_findings: list[str],
    env_vars: Mapping[str, str] | None = None,
    runner: Callable[..., Any] = subprocess.run,
) -> None:
    """Destroy all resources in root_dir."""
    cmd = [
        "terraform",
        "destroy",
        "-input=false",
        "-no-color",
        "-auto-approve",
        f"-var=aws_region={aws_region}",
        f"-var=env={env_name}",
        f"-var=run_id={run_id}",
        f"-var=enabled_findings={json.dumps(enabled_findings)}",
    ]
    _run_tf(cmd, root_dir, env_vars=env_vars, runner=runner)
