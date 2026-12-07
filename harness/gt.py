"""Loaders and contract models for ground truth and capability matrices."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

import yaml

from benchmark.tools import validate_mapping
from harness.config import TRACKS, ContractError


@dataclass(frozen=True)
class ResourceSpec:
    """Resource descriptor for a ground-truth corpus entry."""

    type: str
    tf_address: str | None

    @classmethod
    def from_dict(cls, data: object, *, label: str = "resource") -> ResourceSpec:
        if not isinstance(data, dict):
            raise ContractError(f"{label}: expected mapping, got {type(data).__name__}")
        rtype = data.get("type")
        if not isinstance(rtype, str) or not validate_mapping.RESOURCE_TYPE_RE.match(rtype):
            raise ContractError(f"{label}: invalid resource.type {rtype!r}")
        if "tf_address" not in data:
            raise ContractError(f"{label}: missing resource.tf_address")
        tf_address = data["tf_address"]
        if tf_address is not None and (not isinstance(tf_address, str) or not tf_address.strip()):
            raise ContractError(f"{label}: invalid resource.tf_address {tf_address!r}")
        return cls(type=rtype, tf_address=tf_address)


@dataclass(frozen=True)
class GTEntry:
    """Single ground-truth entry."""

    id: str
    module: str
    variable: str
    scope: str
    category: str
    basis: str
    prowler: tuple[str, ...]
    prowler_mapping: str
    deploy_status: str
    reproducible: str
    corpus: str | None = None
    corpus_reason: str | None = None
    env_a_variant: str | None = None
    resource: ResourceSpec | None = None
    verify: str | None = None
    twin: str | None = None

    @property
    def service(self) -> str | None:
        """Lowercase AWS service namespace derived from resource.type."""
        if self.resource is None:
            return None
        parts = self.resource.type.split("::")
        return parts[1].lower() if len(parts) == 3 else None

    @classmethod
    def from_dict(cls, data: object, *, index: int = 0) -> GTEntry:
        if not isinstance(data, dict):
            raise ContractError(f"findings[{index}]: entry must be a mapping")
        eid = data.get("id")
        if not isinstance(eid, str) or not eid.strip():
            raise ContractError(f"findings[{index}]: missing or invalid id {eid!r}")

        required_strs = (
            "module",
            "variable",
            "scope",
            "category",
            "basis",
            "prowler_mapping",
            "deploy_status",
            "reproducible",
        )
        for field in required_strs:
            val = data.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ContractError(f"{eid}: missing or invalid {field}={val!r}")
        for enum_field, allowed in validate_mapping.ENUMS.items():
            if data[enum_field] not in allowed:
                raise ContractError(f"{eid}: {enum_field}={data[enum_field]!r} not in {sorted(allowed)}")

        prowler = data.get("prowler")
        if not isinstance(prowler, list) or not all(isinstance(p, str) and p.strip() for p in prowler):
            raise ContractError(f"{eid}: prowler must be a list of non-empty strings")

        corpus = data.get("corpus")
        if corpus is not None and corpus not in validate_mapping.CORPUS_VALUES:
            raise ContractError(f"{eid}: invalid corpus={corpus!r}")

        env_a_variant = data.get("env_a_variant")
        if env_a_variant is not None and env_a_variant not in validate_mapping.VARIANT_VALUES:
            raise ContractError(f"{eid}: invalid env_a_variant={env_a_variant!r}")

        res_raw = data.get("resource")
        resource = ResourceSpec.from_dict(res_raw, label=eid) if res_raw is not None else None

        verify = data.get("verify")
        if verify is not None and (
            not isinstance(verify, str) or not validate_mapping.VERIFY_REF_RE.match(verify)
        ):
            raise ContractError(f"{eid}: invalid verify={verify!r}")

        twin = data.get("twin")
        if twin is not None and (
            not isinstance(twin, str) or not validate_mapping.TWIN_RE.match(twin)
        ):
            raise ContractError(f"{eid}: invalid twin={twin!r}")

        if corpus in ("mvp", "target"):
            if env_a_variant is None:
                raise ContractError(f"{eid}: corpus={corpus!r} requires env_a_variant")
            if resource is None:
                raise ContractError(f"{eid}: corpus={corpus!r} requires resource")
            if verify is None:
                raise ContractError(f"{eid}: corpus={corpus!r} requires verify")
            if twin is None:
                raise ContractError(f"{eid}: corpus={corpus!r} requires twin")

        return cls(
            id=eid,
            module=data["module"],
            variable=data["variable"],
            scope=data["scope"],
            category=data["category"],
            basis=data["basis"],
            prowler=tuple(prowler),
            prowler_mapping=data["prowler_mapping"],
            deploy_status=data["deploy_status"],
            reproducible=data["reproducible"],
            corpus=corpus,
            corpus_reason=data.get("corpus_reason"),
            env_a_variant=env_a_variant,
            resource=resource,
            verify=verify,
            twin=twin,
        )


@dataclass(frozen=True)
class CapabilityMatrix:
    """Tool capability matrix mapping tool rule IDs to ground-truth IDs."""

    schema_version: int
    tool: str
    tool_version: str
    track: str
    built_from: str
    rules: dict[str, tuple[str, ...]]

    def checkable_ids(self) -> set[str]:
        """Return union of all GT IDs mapped by any rule in this capability matrix."""
        return {gt_id for gt_ids in self.rules.values() for gt_id in gt_ids}

    def gt_ids_for_rule(self, rule_id: str) -> tuple[str, ...]:
        """Return mapped GT IDs for a tool's native rule_id."""
        return self.rules.get(rule_id, ())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tool": self.tool,
            "tool_version": self.tool_version,
            "track": self.track,
            "built_from": self.built_from,
            "rules": {k: list(v) for k, v in self.rules.items()},
        }

    @classmethod
    def from_dict(
        cls,
        data: object,
        *,
        known_gt_ids: Iterable[str] | None = None,
        expected_tool: str | None = None,
    ) -> CapabilityMatrix:
        if not isinstance(data, dict):
            raise ContractError("capability root must be a mapping")
        sv = data.get("schema_version")
        if isinstance(sv, bool) or sv != 1:
            raise ContractError(f"capability schema_version={sv!r}, expected 1")

        for field in ("tool", "tool_version", "track", "built_from"):
            val = data.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ContractError(f"capability missing or invalid {field}={val!r}")

        if data["track"] not in TRACKS:
            raise ContractError(f"capability track={data['track']!r} not in {TRACKS}")
        if expected_tool is not None and data["tool"] != expected_tool:
            raise ContractError(
                f"capability tool={data['tool']!r} does not match expected tool {expected_tool!r}"
            )

        rules_raw = data.get("rules")
        if not isinstance(rules_raw, dict):
            raise ContractError("capability rules must be a mapping")

        known_set = set(known_gt_ids) if known_gt_ids is not None else None
        parsed_rules: dict[str, tuple[str, ...]] = {}
        for rule_id, gt_list in rules_raw.items():
            if not isinstance(rule_id, str) or not rule_id.strip():
                raise ContractError(f"capability rule id must be non-empty string, got {rule_id!r}")
            if not isinstance(gt_list, list) or not all(
                isinstance(gid, str) and gid.strip() for gid in gt_list
            ):
                raise ContractError(f"capability rule {rule_id!r} must map to list of GT ids")
            if known_set is not None:
                unknown = [gid for gid in gt_list if gid not in known_set]
                if unknown:
                    raise ContractError(
                        f"capability rule {rule_id!r} references unknown GT ids: {unknown}"
                    )
            parsed_rules[rule_id] = tuple(gt_list)

        return cls(
            schema_version=1,
            tool=data["tool"],
            tool_version=data["tool_version"],
            track=data["track"],
            built_from=data["built_from"],
            rules=parsed_rules,
        )


def parse_ground_truth_doc(doc: object) -> dict[str, GTEntry]:
    """Parse an in-memory schema v2 mapping document without repo checks."""
    if not isinstance(doc, dict):
        raise ContractError("ground truth root must be a YAML mapping")
    sv = doc.get("schema_version")
    if isinstance(sv, bool) or sv != validate_mapping.SCHEMA_VERSION:
        raise ContractError(
            f"ground truth schema_version={sv!r}, expected {validate_mapping.SCHEMA_VERSION}"
        )
    findings = doc.get("findings")
    if not isinstance(findings, list):
        raise ContractError("ground truth findings must be a list")

    entries: dict[str, GTEntry] = {}
    for idx, raw in enumerate(findings):
        entry = GTEntry.from_dict(raw, index=idx)
        if entry.id in entries:
            raise ContractError(f"duplicate ground truth id: {entry.id}")
        entries[entry.id] = entry
    return entries


def load_ground_truth(
    path: Path | str | None = None,
    *,
    root: Path | str | None = None,
    check_repo: bool = True,
) -> dict[str, GTEntry]:
    """Load and validate ground truth YAML, returning {id: GTEntry}."""
    try:
        doc = validate_mapping.load(str(path) if path is not None else None)
    except (OSError, yaml.YAMLError) as exc:
        raise ContractError(f"Failed to load ground truth YAML: {exc}") from exc

    if check_repo:
        errors = validate_mapping.validate(
            doc, root=str(root) if root is not None else None
        )
        if errors:
            raise ContractError(
                "Ground truth validation failed:\n" + "\n".join(errors)
            )

    return parse_ground_truth_doc(doc)


def load_capability(
    path: Path | str,
    *,
    known_gt_ids: Iterable[str] | None = None,
    expected_tool: str | None = None,
) -> CapabilityMatrix:
    """Load and validate a capability matrix YAML file."""
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ContractError(f"Failed to load capability file {path}: {exc}") from exc
    return CapabilityMatrix.from_dict(
        raw, known_gt_ids=known_gt_ids, expected_tool=expected_tool
    )
