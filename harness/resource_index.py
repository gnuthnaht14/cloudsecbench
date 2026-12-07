"""Resource index builder and validator."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from harness.config import (
    DEPLOY_ENVS,
    ContractError,
    StepFailedError,
    utc_now_iso,
    validate_utc_iso8601,
    write_json,
)
from harness.gt import GTEntry
from harness.terraform import extract_state_resources

RESOURCE_INDEX_SCHEMA = "cloudsecbench.resource_index/1"
_ID_ATTRS = ("id", "name", "bucket", "key_id")


class MissingResourceError(StepFailedError):
    """Raised when an expected Terraform address is absent from state (exit 1)."""


@dataclass(frozen=True)
class ResourceRecord:
    """Single deployed AWS resource associated with an enabled GT entry."""

    tf_address: str
    tf_type: str
    arn: str | None
    ids: tuple[str, ...]

    def matches_finding(self, resource_arn: str | None, resource_id: str | None) -> bool:
        """Exact match on ARN or any recorded identifier."""
        if self.arn is not None and resource_arn == self.arn:
            return True
        if resource_id is not None and resource_id in self.ids:
            return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "tf_address": self.tf_address,
            "tf_type": self.tf_type,
            "arn": self.arn,
            "ids": list(self.ids),
        }

    @classmethod
    def from_dict(cls, data: object) -> ResourceRecord:
        if not isinstance(data, dict):
            raise ContractError("resource_index ResourceRecord must be a mapping")
        for field in ("tf_address", "tf_type"):
            val = data.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ContractError(f"ResourceRecord missing or invalid {field}={val!r}")
        if "arn" not in data:
            raise ContractError("ResourceRecord missing 'arn'")
        arn = data["arn"]
        if arn is not None and not isinstance(arn, str):
            raise ContractError(f"ResourceRecord arn must be str or null, got {arn!r}")
        ids_raw = data.get("ids")
        if not isinstance(ids_raw, list) or not all(isinstance(i, str) and i for i in ids_raw):
            raise ContractError(f"ResourceRecord ids must be a list of non-empty strings, got {ids_raw!r}")
        return cls(
            tf_address=data["tf_address"],
            tf_type=data["tf_type"],
            arn=arn,
            ids=tuple(ids_raw),
        )


@dataclass(frozen=True)
class IndexEntry:
    """Resource index entry for one enabled GT id."""

    scope: str
    resources: tuple[ResourceRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "scope": self.scope,
            "resources": [r.to_dict() for r in self.resources],
        }

    @classmethod
    def from_dict(cls, data: object) -> IndexEntry:
        if not isinstance(data, dict):
            raise ContractError("resource_index IndexEntry must be a mapping")
        scope = data.get("scope")
        if scope not in ("resource", "account"):
            raise ContractError(f"IndexEntry invalid scope={scope!r}")
        res_raw = data.get("resources")
        if not isinstance(res_raw, list):
            raise ContractError("IndexEntry resources must be a list")
        return cls(
            scope=scope,
            resources=tuple(ResourceRecord.from_dict(r) for r in res_raw),
        )


@dataclass(frozen=True)
class ResourceIndex:
    """Serialized resource_index.json document."""

    schema: str
    run_id: str
    env: str
    account_id: str
    region: str
    created_at: str
    entries: dict[str, IndexEntry]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "run_id": self.run_id,
            "env": self.env,
            "account_id": self.account_id,
            "region": self.region,
            "created_at": self.created_at,
            "entries": {k: v.to_dict() for k, v in self.entries.items()},
        }

    @classmethod
    def from_dict(cls, data: object) -> ResourceIndex:
        if not isinstance(data, dict):
            raise ContractError("resource_index root must be a mapping")
        schema = data.get("schema")
        if schema != RESOURCE_INDEX_SCHEMA:
            raise ContractError(
                f"resource_index schema={schema!r}, expected {RESOURCE_INDEX_SCHEMA!r}"
            )
        for field in ("run_id", "account_id", "region"):
            val = data.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ContractError(f"resource_index missing or invalid {field}={val!r}")
        env = data.get("env")
        if env not in DEPLOY_ENVS:
            raise ContractError(f"resource_index env={env!r} not in {DEPLOY_ENVS}")
        created_at = validate_utc_iso8601(data.get("created_at"), "created_at")

        entries_raw = data.get("entries")
        if not isinstance(entries_raw, dict):
            raise ContractError("resource_index entries must be a mapping")
        entries: dict[str, IndexEntry] = {}
        for gt_id, entry_obj in entries_raw.items():
            if not isinstance(gt_id, str) or not gt_id.strip():
                raise ContractError(f"resource_index invalid gt_id key {gt_id!r}")
            entries[gt_id] = IndexEntry.from_dict(entry_obj)

        return cls(
            schema=schema,
            run_id=data["run_id"],
            env=env,
            account_id=data["account_id"],
            region=data["region"],
            created_at=created_at,
            entries=entries,
        )


def _extract_ids(values: dict[str, Any]) -> tuple[str, ...]:
    seen: list[str] = []
    for attr in _ID_ATTRS:
        val = values.get(attr)
        if isinstance(val, str) and val and val not in seen:
            seen.append(val)
    return tuple(seen)


def build_resource_index(
    state_json: dict[str, Any],
    gt_entries: dict[str, GTEntry],
    *,
    run_id: str,
    env: str,
    account_id: str,
    region: str,
    enabled_ids: Iterable[str],
    created_at: str | None = None,
) -> ResourceIndex:
    """Pure builder creating resource index from Terraform state JSON and GT entries."""
    if env not in DEPLOY_ENVS:
        raise ContractError(f"resource_index env must be one of {DEPLOY_ENVS}, got {env!r}")

    timestamp = utc_now_iso() if created_at is None else validate_utc_iso8601(created_at, "created_at")
    state_resources = extract_state_resources(state_json)

    entries: dict[str, IndexEntry] = {}
    for gt_id in enabled_ids:
        if gt_id not in gt_entries:
            raise ContractError(f"Enabled GT id {gt_id!r} not found in ground truth")
        gt = gt_entries[gt_id]

        if env in ("A1", "A2"):
            if gt.resource is None:
                raise ContractError(f"{gt_id}: missing resource specification")
            address = gt.resource.tf_address
        else:
            if not gt.twin:
                raise ContractError(f"{gt_id}: missing twin address")
            address = gt.twin

        if address is None:
            entries[gt_id] = IndexEntry(scope=gt.scope, resources=())
            continue

        if address not in state_resources:
            raise MissingResourceError(
                f"Expected Terraform address {address!r} for {gt_id} (env {env}) missing from state"
            )

        res = state_resources[address]
        tf_type = res.get("type")
        if not isinstance(tf_type, str) or not tf_type:
            raise ContractError(f"State resource {address!r} missing 'type'")
        values = res.get("values") or {}
        if not isinstance(values, dict):
            values = {}

        arn_raw = values.get("arn")
        arn = arn_raw if isinstance(arn_raw, str) and arn_raw else None
        ids = _extract_ids(values)

        entries[gt_id] = IndexEntry(
            scope=gt.scope,
            resources=(
                ResourceRecord(
                    tf_address=address,
                    tf_type=tf_type,
                    arn=arn,
                    ids=ids,
                ),
            ),
        )

    return ResourceIndex(
        schema=RESOURCE_INDEX_SCHEMA,
        run_id=run_id,
        env=env,
        account_id=account_id,
        region=region,
        created_at=timestamp,
        entries=entries,
    )


def write_resource_index(path: Path | str, index: ResourceIndex) -> None:
    """Serialize resource_index.json."""
    write_json(Path(path), index.to_dict())


def load_resource_index(path: Path | str) -> ResourceIndex:
    """Load and validate resource_index.json (exit 2 on contract violation)."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ContractError(f"Failed to load resource_index {path}: {exc}") from exc
    return ResourceIndex.from_dict(data)
