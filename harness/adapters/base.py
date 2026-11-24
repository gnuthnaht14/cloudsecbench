"""Adapter base contracts: ScanContext, RunResult, Finding, ToolError."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from harness.config import ENVS, TRACKS, ContractError

FINDING_SCHEMA = "cloudsecbench.finding/1"
TOOL_ERROR_SCHEMA = "cloudsecbench.tool_error/1"

VALID_STATUSES = ("FAIL", "PASS")
VALID_ERROR_KINDS = (
    "access_denied",
    "throttled",
    "timeout",
    "crash",
    "region_not_scanned",
    "other",
)


@dataclass(frozen=True)
class ScanContext:
    """Execution context passed to an adapter's run() and normalize()."""

    run_id: str
    env: str
    account_id: str
    region: str
    raw_dir: Path
    aws_profile: str | None = None
    plan_json: Path | None = None


@dataclass(frozen=True)
class Finding:
    """Normalized finding record."""

    schema: str
    run_id: str
    env: str
    tool: str
    track: str
    rule_id: str
    status: str
    account_id: str | None
    region: str | None
    resource_arn: str | None
    resource_id: str | None
    tf_address: str | None
    raw_ref: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "run_id": self.run_id,
            "env": self.env,
            "tool": self.tool,
            "track": self.track,
            "rule_id": self.rule_id,
            "status": self.status,
            "account_id": self.account_id,
            "region": self.region,
            "resource_arn": self.resource_arn,
            "resource_id": self.resource_id,
            "tf_address": self.tf_address,
            "raw_ref": self.raw_ref,
        }

    @classmethod
    def from_dict(cls, data: object) -> Finding:
        if not isinstance(data, dict):
            raise ContractError("Finding record must be a mapping")
        schema = data.get("schema")
        if schema != FINDING_SCHEMA:
            raise ContractError(f"Finding schema={schema!r}, expected {FINDING_SCHEMA!r}")

        for field in ("run_id", "tool", "rule_id", "raw_ref"):
            val = data.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ContractError(f"Finding missing or invalid {field}={val!r}")

        env = data.get("env")
        if env not in ENVS:
            raise ContractError(f"Finding env={env!r} not in {ENVS}")
        track = data.get("track")
        if track not in TRACKS:
            raise ContractError(f"Finding track={track!r} not in {TRACKS}")
        status = data.get("status")
        if status not in VALID_STATUSES:
            raise ContractError(f"Finding status={status!r} not in {VALID_STATUSES}")

        account_id = data.get("account_id")
        region = data.get("region")
        resource_arn = data.get("resource_arn")
        resource_id = data.get("resource_id")
        tf_address = data.get("tf_address")

        for opt_field, opt_val in (
            ("account_id", account_id),
            ("region", region),
            ("resource_arn", resource_arn),
            ("resource_id", resource_id),
            ("tf_address", tf_address),
        ):
            if opt_val is not None and not isinstance(opt_val, str):
                raise ContractError(
                    f"Finding {opt_field} must be str or null, got {opt_val!r}"
                )

        if track == "runtime" and tf_address is not None:
            raise ContractError(f"Runtime finding must have tf_address=null, got {tf_address!r}")
        if track == "iac":
            if not tf_address:
                raise ContractError("IaC finding requires non-empty tf_address")
            if account_id is not None or region is not None:
                raise ContractError("IaC finding must have account_id=null and region=null")

        return cls(
            schema=schema,
            run_id=data["run_id"],
            env=env,
            tool=data["tool"],
            track=track,
            rule_id=data["rule_id"],
            status=status,
            account_id=account_id,
            region=region,
            resource_arn=resource_arn,
            resource_id=resource_id,
            tf_address=tf_address,
            raw_ref=data["raw_ref"],
        )


@dataclass(frozen=True)
class ToolError:
    """Normalized tool error record."""

    schema: str
    run_id: str
    env: str
    tool: str
    kind: str
    service: str
    region: str | None
    message: str
    raw_ref: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "run_id": self.run_id,
            "env": self.env,
            "tool": self.tool,
            "kind": self.kind,
            "service": self.service,
            "region": self.region,
            "message": self.message,
            "raw_ref": self.raw_ref,
        }

    @classmethod
    def from_dict(cls, data: object) -> ToolError:
        if not isinstance(data, dict):
            raise ContractError("ToolError record must be a mapping")
        schema = data.get("schema")
        if schema != TOOL_ERROR_SCHEMA:
            raise ContractError(
                f"ToolError schema={schema!r}, expected {TOOL_ERROR_SCHEMA!r}"
            )

        for field in ("run_id", "tool", "service", "message", "raw_ref"):
            val = data.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ContractError(f"ToolError missing or invalid {field}={val!r}")

        env = data.get("env")
        if env not in ENVS:
            raise ContractError(f"ToolError env={env!r} not in {ENVS}")
        kind = data.get("kind")
        if kind not in VALID_ERROR_KINDS:
            raise ContractError(f"ToolError kind={kind!r} not in {VALID_ERROR_KINDS}")

        service = data["service"]
        if service != "*" and service != service.lower():
            raise ContractError(
                f"ToolError service must be lowercase AWS namespace or '*', got {service!r}"
            )

        region = data.get("region")
        if region is not None and not isinstance(region, str):
            raise ContractError(f"ToolError region must be str or null, got {region!r}")

        return cls(
            schema=schema,
            run_id=data["run_id"],
            env=env,
            tool=data["tool"],
            kind=kind,
            service=service,
            region=region,
            message=data["message"],
            raw_ref=data["raw_ref"],
        )


@dataclass(frozen=True)
class RunResult:
    """Summary returned by Adapter.run()."""

    tool: str
    env: str
    exit_code: int
    raw_dir: Path
    duration_seconds: float
    errors: tuple[ToolError, ...] = ()
    dropped_non_binary_count: int = 0


def load_findings_jsonl(path: Path | str) -> list[Finding]:
    """Read and contract-validate a findings JSONL file."""
    p = Path(path)
    records: list[Finding] = []
    try:
        lines = p.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ContractError(f"Failed to read findings file {p}: {exc}") from exc
    for lineno, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ContractError(f"{p}:{lineno}: invalid JSON: {exc}") from exc
        records.append(Finding.from_dict(obj))
    return records


def load_errors_jsonl(path: Path | str) -> list[ToolError]:
    """Read and contract-validate a tool_error JSONL file."""
    p = Path(path)
    records: list[ToolError] = []
    try:
        lines = p.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ContractError(f"Failed to read errors file {p}: {exc}") from exc
    for lineno, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ContractError(f"{p}:{lineno}: invalid JSON: {exc}") from exc
        records.append(ToolError.from_dict(obj))
    return records


def write_jsonl(path: Path | str, records: Iterable[Finding | ToolError]) -> None:
    """Write normalized records as UTF-8 JSON Lines with sorted keys."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(r.to_dict(), sort_keys=True) for r in records]
    content = ("\n".join(lines) + "\n") if lines else ""
    p.write_text(content, encoding="utf-8")
