"""Run directory layout, run.json, versions.json, and steps.jsonl."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

import boto3

from harness.config import (
    ALL_PURPOSES,
    DEPLOY_ENVS,
    ENVS,
    ContractError,
    validate_utc_iso8601,
    write_json,
)
from harness.gt import GTEntry

RUN_SCHEMA = "cloudsecbench.run/1"
VERSIONS_SCHEMA = "cloudsecbench.versions/1"
RUN_ID_RE = re.compile(r"^r\d{8}-\d+$")

VALID_STEPS = (
    "baseline",
    "plan",
    "apply",
    "index",
    "verify",
    "wait",
    "scan",
    "destroy",
    "cleanup",
    "score",
    "report",
)
VALID_STEP_STATUSES = ("ok", "failed", "skipped")


@dataclass(frozen=True)
class RunCost:
    """Cost sub-record in run.json."""

    usd: float | None = None
    method: str | None = None
    recorded_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "usd": self.usd,
            "method": self.method,
            "recorded_at": self.recorded_at,
        }

    @classmethod
    def from_dict(cls, data: object) -> RunCost:
        if not isinstance(data, dict):
            raise ContractError("run.json cost must be a mapping")
        usd = data.get("usd")
        if usd is not None and (isinstance(usd, bool) or not isinstance(usd, (int, float))):
            raise ContractError(f"run.json cost.usd must be number or null, got {usd!r}")
        method = data.get("method")
        if method is not None and not isinstance(method, str):
            raise ContractError(f"run.json cost.method must be str or null, got {method!r}")
        recorded_at = data.get("recorded_at")
        if recorded_at is not None:
            validate_utc_iso8601(recorded_at, "cost.recorded_at")
        return cls(
            usd=float(usd) if usd is not None else None,
            method=method,
            recorded_at=recorded_at,
        )


@dataclass(frozen=True)
class RunMetadata:
    """Serialized run.json document."""

    schema: str
    run_id: str
    purpose: str
    created_at: str
    git_commit: str
    git_dirty: bool
    capability_commits: dict[str, str]
    account_id: str
    region: str
    envs: tuple[str, ...]
    tools: tuple[str, ...]
    enabled: dict[str, tuple[str, ...]]
    cost: RunCost = RunCost()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "run_id": self.run_id,
            "purpose": self.purpose,
            "created_at": self.created_at,
            "git_commit": self.git_commit,
            "git_dirty": self.git_dirty,
            "capability_commits": dict(self.capability_commits),
            "account_id": self.account_id,
            "region": self.region,
            "envs": list(self.envs),
            "tools": list(self.tools),
            "enabled": {k: list(v) for k, v in self.enabled.items()},
            "cost": self.cost.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: object) -> RunMetadata:
        if not isinstance(data, dict):
            raise ContractError("run.json root must be a mapping")
        schema = data.get("schema")
        if schema != RUN_SCHEMA:
            raise ContractError(f"run.json schema={schema!r}, expected {RUN_SCHEMA!r}")

        run_id = data.get("run_id")
        if not isinstance(run_id, str) or not RUN_ID_RE.match(run_id):
            raise ContractError(f"run.json invalid run_id={run_id!r}")

        purpose = data.get("purpose")
        if purpose not in ALL_PURPOSES:
            raise ContractError(f"run.json purpose={purpose!r} not in {ALL_PURPOSES}")

        created_at = validate_utc_iso8601(data.get("created_at"), "created_at")

        for field in ("git_commit", "account_id", "region"):
            val = data.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ContractError(f"run.json missing or invalid {field}={val!r}")

        git_dirty = data.get("git_dirty")
        if not isinstance(git_dirty, bool):
            raise ContractError(f"run.json git_dirty must be bool, got {git_dirty!r}")

        cap_commits = data.get("capability_commits")
        if not isinstance(cap_commits, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in cap_commits.items()
        ):
            raise ContractError("run.json capability_commits must be dict[str, str]")

        envs_raw = data.get("envs")
        if not isinstance(envs_raw, list) or not all(e in DEPLOY_ENVS for e in envs_raw):
            raise ContractError(f"run.json envs must be subset of {DEPLOY_ENVS}, got {envs_raw!r}")

        tools_raw = data.get("tools")
        if not isinstance(tools_raw, list) or not all(
            isinstance(t, str) and t.strip() for t in tools_raw
        ):
            raise ContractError(f"run.json tools must be list[str], got {tools_raw!r}")

        enabled_raw = data.get("enabled")
        if not isinstance(enabled_raw, dict):
            raise ContractError("run.json enabled must be a mapping")
        enabled: dict[str, tuple[str, ...]] = {}
        for env_name, ids in enabled_raw.items():
            if env_name not in DEPLOY_ENVS:
                raise ContractError(f"run.json enabled key {env_name!r} not in {DEPLOY_ENVS}")
            if not isinstance(ids, list) or not all(isinstance(i, str) and i for i in ids):
                raise ContractError(f"run.json enabled[{env_name!r}] must be list[str]")
            enabled[env_name] = tuple(ids)

        cost = RunCost.from_dict(data.get("cost"))
        return cls(
            schema=schema,
            run_id=run_id,
            purpose=purpose,
            created_at=created_at,
            git_commit=data["git_commit"],
            git_dirty=git_dirty,
            capability_commits=dict(cap_commits),
            account_id=data["account_id"],
            region=data["region"],
            envs=tuple(envs_raw),
            tools=tuple(tools_raw),
            enabled=enabled,
            cost=cost,
        )


@dataclass(frozen=True)
class StepRecord:
    """Single line of steps.jsonl."""

    run_id: str
    env: str | None
    step: str
    tool: str | None
    started_at: str
    ended_at: str
    status: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "env": self.env,
            "step": self.step,
            "tool": self.tool,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "status": self.status,
            "detail": self.detail,
        }

    @classmethod
    def from_dict(cls, data: object) -> StepRecord:
        if not isinstance(data, dict):
            raise ContractError("steps.jsonl line must be a mapping")
        run_id = data.get("run_id")
        if not isinstance(run_id, str) or not run_id.strip():
            raise ContractError(f"StepRecord invalid run_id={run_id!r}")
        env = data.get("env")
        if env is not None and env not in ENVS:
            raise ContractError(f"StepRecord invalid env={env!r}")
        step = data.get("step")
        if step not in VALID_STEPS:
            raise ContractError(f"StepRecord invalid step={step!r}")
        tool = data.get("tool")
        if tool is not None and not isinstance(tool, str):
            raise ContractError(f"StepRecord invalid tool={tool!r}")
        started_at = validate_utc_iso8601(data.get("started_at"), "started_at")
        ended_at = validate_utc_iso8601(data.get("ended_at"), "ended_at")
        status = data.get("status")
        if status not in VALID_STEP_STATUSES:
            raise ContractError(f"StepRecord invalid status={status!r}")
        detail = data.get("detail", "")
        if not isinstance(detail, str):
            raise ContractError(f"StepRecord detail must be str, got {detail!r}")
        return cls(
            run_id=run_id,
            env=env,
            step=step,
            tool=tool,
            started_at=started_at,
            ended_at=ended_at,
            status=status,
            detail=detail,
        )


def next_run_id(results_dir: Path, *, today: date | None = None) -> str:
    """Generate next unused run_id in r<YYYYMMDD>-<n> format."""
    d = today or datetime.now(timezone.utc).date()
    prefix = f"r{d.strftime('%Y%m%d')}-"
    existing_n: list[int] = []
    if results_dir.is_dir():
        for child in results_dir.iterdir():
            if child.is_dir() and child.name.startswith(prefix):
                suffix = child.name[len(prefix) :]
                if suffix.isdigit():
                    existing_n.append(int(suffix))
    next_n = (max(existing_n) + 1) if existing_n else 1
    return f"{prefix}{next_n}"


def run_dir_for(results_dir: Path, run_id: str) -> Path:
    if not RUN_ID_RE.match(run_id):
        raise ContractError(f"Invalid run_id {run_id!r}; expected rYYYYMMDD-n")
    return results_dir / run_id


def write_run_metadata(path: Path | str, meta: RunMetadata) -> None:
    write_json(Path(path), meta.to_dict())


def load_run_metadata(path: Path | str) -> RunMetadata:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ContractError(f"Failed to load run.json {path}: {exc}") from exc
    return RunMetadata.from_dict(data)


def append_step(run_dir: Path, record: StepRecord) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    steps_path = run_dir / "steps.jsonl"
    with steps_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record.to_dict(), sort_keys=True) + "\n")


def load_steps(run_dir: Path) -> list[StepRecord]:
    steps_path = run_dir / "steps.jsonl"
    if not steps_path.is_file():
        return []
    out: list[StepRecord] = []
    for line in steps_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            out.append(StepRecord.from_dict(json.loads(line)))
    return out


def capability_commit(
    repo_root: Path,
    tool: str,
    *,
    runner: Callable[..., Any] = subprocess.run,
) -> str:
    """Return latest git commit hash touching benchmark/mappings/capability/<tool>.yaml."""
    rel = f"benchmark/mappings/capability/{tool}.yaml"
    try:
        proc = runner(
            ["git", "log", "-n", "1", "--format=%H", "--", rel],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        return (proc.stdout or "").strip() if proc.returncode == 0 else ""
    except OSError:
        return ""


def _parse_lock_versions(lock_path: Path) -> dict[str, str]:
    if not lock_path.is_file():
        return {}
    versions: dict[str, str] = {}
    current: str | None = None
    for line in lock_path.read_text(encoding="utf-8").splitlines():
        m_prov = re.match(r'\s*provider\s+"[^"]+/([^"/]+)"', line)
        if m_prov:
            current = m_prov.group(1)
            continue
        m_ver = re.match(r'\s*version\s*=\s*"([^"]+)"', line)
        if m_ver and current:
            versions[current] = m_ver.group(1)
            current = None
    return versions


def collect_versions(
    run_id: str,
    tools: Iterable[str],
    *,
    repo_root: Path,
    tool_versions: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Collect versions.json payload."""
    tf_ver = ""
    try:
        proc = subprocess.run(
            ["terraform", "version", "-json"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            tf_ver = json.loads(proc.stdout).get("terraform_version", "")
    except (OSError, json.JSONDecodeError):
        tf_ver = ""

    providers = _parse_lock_versions(repo_root / "sadcloud" / ".terraform.lock.hcl")
    return {
        "schema": VERSIONS_SCHEMA,
        "run_id": run_id,
        "terraform": tf_ver,
        "providers": providers,
        "python": sys.version.split()[0],
        "boto3": boto3.__version__,
        "tools": dict(tool_versions or {}),
    }


def write_versions(path: Path | str, versions: Mapping[str, Any]) -> None:
    write_json(Path(path), versions)


def resolve_enabled_by_env(
    gt_entries: Mapping[str, GTEntry],
    envs: Sequence[str],
    purpose: str,
) -> dict[str, tuple[str, ...]]:
    """Determine enabled GT IDs per env from ground-truth corpus/env_a_variant."""
    allowed_corpora = ("mvp",) if purpose in ("m1", "dev") else ("mvp", "target")
    by_env: dict[str, list[str]] = {}
    a_union: list[str] = []

    for env_name in envs:
        if env_name in ("A1", "A2"):
            ids = sorted(
                gid
                for gid, e in gt_entries.items()
                if e.corpus in allowed_corpora and e.env_a_variant == env_name
            )
            by_env[env_name] = ids
            for gid in ids:
                if gid not in a_union:
                    a_union.append(gid)

    result: dict[str, tuple[str, ...]] = {k: tuple(v) for k, v in by_env.items()}
    if "B" in envs:
        b_ids = a_union or sorted(
            gid for gid, e in gt_entries.items() if e.corpus in allowed_corpora
        )
        result["B"] = tuple(b_ids)
    return result
