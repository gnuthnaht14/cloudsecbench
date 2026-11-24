"""Independent ground-truth verification registry and runner."""
from __future__ import annotations

import importlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from harness.config import (
    DEPLOY_ENVS,
    ContractError,
    utc_now_iso,
    validate_utc_iso8601,
    write_json,
)
from harness.gt import GTEntry
from harness.resource_index import ResourceIndex

VERIFY_SCHEMA = "cloudsecbench.verify/1"
_VERIFY_REF_RE = re.compile(r"^([a-z0-9_]+)\.([a-z0-9_]+)$")


@dataclass(frozen=True)
class VerifyEntryResult:
    """Single entry outcome in verify.json."""

    function: str
    value: bool | None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "function": self.function,
            "value": self.value,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: object) -> VerifyEntryResult:
        if not isinstance(data, dict):
            raise ContractError("verify entry must be a mapping")
        fn = data.get("function")
        if not isinstance(fn, str) or not _VERIFY_REF_RE.match(fn):
            raise ContractError(f"verify entry invalid function={fn!r}")
        if "value" not in data:
            raise ContractError("verify entry missing 'value'")
        value = data["value"]
        error = data.get("error")
        if value is None:
            if not isinstance(error, str) or not error.strip():
                raise ContractError("verify entry with value=null requires non-empty error")
        elif isinstance(value, bool):
            if error is not None:
                raise ContractError("verify entry with boolean value must have error=null")
        else:
            raise ContractError(f"verify entry value must be bool or null, got {value!r}")
        return cls(function=fn, value=value, error=error)


@dataclass(frozen=True)
class VerifyReport:
    """Serialized verify.json document."""

    schema: str
    run_id: str
    env: str
    checked_at: str
    results: dict[str, VerifyEntryResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "run_id": self.run_id,
            "env": self.env,
            "checked_at": self.checked_at,
            "results": {k: v.to_dict() for k, v in self.results.items()},
        }

    @classmethod
    def from_dict(cls, data: object) -> VerifyReport:
        if not isinstance(data, dict):
            raise ContractError("verify.json root must be a mapping")
        schema = data.get("schema")
        if schema != VERIFY_SCHEMA:
            raise ContractError(f"verify schema={schema!r}, expected {VERIFY_SCHEMA!r}")
        run_id = data.get("run_id")
        if not isinstance(run_id, str) or not run_id.strip():
            raise ContractError(f"verify invalid run_id={run_id!r}")
        env = data.get("env")
        if env not in DEPLOY_ENVS:
            raise ContractError(f"verify env={env!r} not in {DEPLOY_ENVS}")
        checked_at = validate_utc_iso8601(data.get("checked_at"), "checked_at")

        results_raw = data.get("results")
        if not isinstance(results_raw, dict):
            raise ContractError("verify results must be a mapping")
        results: dict[str, VerifyEntryResult] = {}
        for gt_id, entry_obj in results_raw.items():
            if not isinstance(gt_id, str) or not gt_id.strip():
                raise ContractError(f"verify invalid gt_id key {gt_id!r}")
            results[gt_id] = VerifyEntryResult.from_dict(entry_obj)

        return cls(
            schema=schema,
            run_id=run_id,
            env=env,
            checked_at=checked_at,
            results=results,
        )


def resolve(ref: str) -> Callable[[Any, dict[str, Any]], bool]:
    """Resolve '<module>.<function>' under benchmark.verify to a callable."""
    m = _VERIFY_REF_RE.match(ref) if isinstance(ref, str) else None
    if not m:
        raise ValueError(f"Invalid verify reference {ref!r}; expected '<module>.<function>'")
    mod_name, fn_name = m.groups()
    module = importlib.import_module(f"benchmark.verify.{mod_name}")
    fn = getattr(module, fn_name, None)
    if not callable(fn):
        raise AttributeError(f"Verify function {ref!r} not found or not callable")
    return fn


def run_verify(
    session: Any,
    resource_index: ResourceIndex,
    gt_entries: dict[str, GTEntry],
    *,
    checked_at: str | None = None,
) -> VerifyReport:
    """Execute independent verify() for each entry in resource_index."""
    timestamp = (
        utc_now_iso()
        if checked_at is None
        else validate_utc_iso8601(checked_at, "checked_at")
    )
    results: dict[str, VerifyEntryResult] = {}

    for gt_id, idx_entry in resource_index.entries.items():
        gt = gt_entries.get(gt_id)
        if gt is None or not gt.verify:
            raise ContractError(f"GT entry {gt_id!r} missing verify reference")
        ref = gt.verify
        target = {
            "gt_id": gt_id,
            "env": resource_index.env,
            "account_id": resource_index.account_id,
            "region": resource_index.region,
            "resources": [r.to_dict() for r in idx_entry.resources],
        }
        try:
            fn = resolve(ref)
            val = fn(session, target)
            if not isinstance(val, bool):
                raise TypeError(f"{ref} returned {type(val).__name__}, expected bool")
            results[gt_id] = VerifyEntryResult(function=ref, value=val, error=None)
        except Exception as exc:
            # Errors are NEVER turned into False.
            results[gt_id] = VerifyEntryResult(
                function=ref,
                value=None,
                error=f"{type(exc).__name__}: {exc}",
            )

    return VerifyReport(
        schema=VERIFY_SCHEMA,
        run_id=resource_index.run_id,
        env=resource_index.env,
        checked_at=timestamp,
        results=results,
    )


def write_verify_report(path: Path | str, report: VerifyReport) -> None:
    """Serialize verify.json."""
    write_json(Path(path), report.to_dict())


def load_verify_report(path: Path | str) -> VerifyReport:
    """Load and validate verify.json."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ContractError(f"Failed to load verify report {path}: {exc}") from exc
    return VerifyReport.from_dict(data)
