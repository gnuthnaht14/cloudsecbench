"""Report-only leftover check (`bench cleanup`).

Strictly read-only: never creates, modifies, or deletes any AWS resource.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from botocore.exceptions import ClientError

from harness.config import (
    DEPLOY_ENVS,
    ContractError,
    SafetyStopError,
    require_account_and_region,
    utc_now_iso,
    validate_utc_iso8601,
    write_json,
)

CLEANUP_SCHEMA = "cloudsecbench.cleanup/1"

_FIXED_IAM_GROUPS = frozenset({"sadcloudInlineGroup", "sadcloud_superuser"})
_FIXED_IAM_USERS = frozenset({"sadcloudInlineUser"})
_FIXED_IAM_ROLE_PREFIXES = ("terraform-", "eks-cluster-sadcloud", "awsconfig-")
_FIXED_KMS_ALIASES = frozenset({"alias/exposed", "alias/unrotated"})
_ACTIVE_CFN_STATUSES = [
    "CREATE_IN_PROGRESS",
    "CREATE_FAILED",
    "CREATE_COMPLETE",
    "ROLLBACK_IN_PROGRESS",
    "ROLLBACK_FAILED",
    "ROLLBACK_COMPLETE",
    "DELETE_IN_PROGRESS",
    "DELETE_FAILED",
    "UPDATE_IN_PROGRESS",
    "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS",
    "UPDATE_COMPLETE",
    "UPDATE_FAILED",
    "UPDATE_ROLLBACK_IN_PROGRESS",
    "UPDATE_ROLLBACK_FAILED",
    "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS",
    "UPDATE_ROLLBACK_COMPLETE",
    "REVIEW_IN_PROGRESS",
    "IMPORT_IN_PROGRESS",
    "IMPORT_COMPLETE",
    "IMPORT_ROLLBACK_IN_PROGRESS",
    "IMPORT_ROLLBACK_FAILED",
    "IMPORT_ROLLBACK_COMPLETE",
]


@dataclass(frozen=True)
class LeftoverItem:
    """Single resource or pending-deletion item observed during cleanup check."""

    source: str
    service: str
    resource_type: str
    identifier: str
    detail: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "source": self.source,
            "service": self.service,
            "resource_type": self.resource_type,
            "identifier": self.identifier,
            "detail": self.detail,
        }

    @classmethod
    def from_dict(cls, data: object) -> LeftoverItem:
        if not isinstance(data, dict):
            raise ContractError("cleanup LeftoverItem must be a mapping")
        for field in ("source", "service", "resource_type", "identifier"):
            val = data.get(field)
            if not isinstance(val, str) or not val:
                raise ContractError(f"LeftoverItem missing or invalid {field}={val!r}")
        detail = data.get("detail", "")
        if not isinstance(detail, str):
            raise ContractError(f"LeftoverItem detail must be string, got {detail!r}")
        return cls(
            source=data["source"],
            service=data["service"],
            resource_type=data["resource_type"],
            identifier=data["identifier"],
            detail=detail,
        )


@dataclass(frozen=True)
class CleanupReport:
    """Report produced by `bench cleanup`."""

    schema: str
    run_id: str
    env: str
    account_id: str
    region: str
    checked_at: str
    tagged_leftovers: tuple[LeftoverItem, ...]
    fixed_name_leftovers: tuple[LeftoverItem, ...]
    kms_pending_deletion: tuple[LeftoverItem, ...]
    account_state: dict[str, Any]

    @property
    def is_empty(self) -> bool:
        """True when no tagged or fixed-name leftovers remain (KMS pending deletion excluded)."""
        return len(self.tagged_leftovers) == 0 and len(self.fixed_name_leftovers) == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "run_id": self.run_id,
            "env": self.env,
            "account_id": self.account_id,
            "region": self.region,
            "checked_at": self.checked_at,
            "is_empty": self.is_empty,
            "tagged_leftovers": [x.to_dict() for x in self.tagged_leftovers],
            "fixed_name_leftovers": [x.to_dict() for x in self.fixed_name_leftovers],
            "kms_pending_deletion": [x.to_dict() for x in self.kms_pending_deletion],
            "account_state": dict(self.account_state),
        }

    @classmethod
    def from_dict(cls, data: object) -> CleanupReport:
        if not isinstance(data, dict):
            raise ContractError("cleanup report root must be a mapping")
        schema = data.get("schema")
        if schema != CLEANUP_SCHEMA:
            raise ContractError(f"cleanup schema={schema!r}, expected {CLEANUP_SCHEMA!r}")
        for field in ("run_id", "account_id", "region"):
            val = data.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ContractError(f"cleanup missing or invalid {field}={val!r}")
        env = data.get("env")
        if env not in DEPLOY_ENVS:
            raise ContractError(f"cleanup env={env!r} not in {DEPLOY_ENVS}")
        checked_at = validate_utc_iso8601(data.get("checked_at"), "checked_at")

        def _parse_items(key: str) -> tuple[LeftoverItem, ...]:
            raw = data.get(key)
            if not isinstance(raw, list):
                raise ContractError(f"cleanup {key} must be a list")
            return tuple(LeftoverItem.from_dict(x) for x in raw)

        account_state = data.get("account_state")
        if not isinstance(account_state, dict):
            raise ContractError("cleanup account_state must be a mapping")

        return cls(
            schema=schema,
            run_id=data["run_id"],
            env=env,
            account_id=data["account_id"],
            region=data["region"],
            checked_at=checked_at,
            tagged_leftovers=_parse_items("tagged_leftovers"),
            fixed_name_leftovers=_parse_items("fixed_name_leftovers"),
            kms_pending_deletion=_parse_items("kms_pending_deletion"),
            account_state=dict(account_state),
        )


def _check_tagged_resources(session: Any, region: str, run_id: str) -> list[LeftoverItem]:
    client = session.client("resourcegroupstaggingapi", region_name=region)
    items: list[LeftoverItem] = []
    token: str | None = None
    while True:
        kwargs: dict[str, Any] = {
            "TagFilters": [{"Key": "cloudsecbench:run", "Values": [run_id]}]
        }
        if token:
            kwargs["PaginationToken"] = token
        resp = client.get_resources(**kwargs)
        for entry in resp.get("ResourceTagMappingList", []):
            arn = entry.get("ResourceARN", "")
            parts = arn.split(":")
            service = parts[2] if len(parts) > 2 else "unknown"
            items.append(
                LeftoverItem(
                    source="tag",
                    service=service,
                    resource_type="tagged_resource",
                    identifier=arn,
                    detail=f"cloudsecbench:run={run_id}",
                )
            )
        token = resp.get("PaginationToken") or None
        if not token:
            break
    return items


def _check_kms_pending_deletion(
    session: Any, region: str, run_id: str
) -> list[LeftoverItem]:
    kms = session.client("kms", region_name=region)
    items: list[LeftoverItem] = []
    marker: str | None = None
    while True:
        kwargs: dict[str, Any] = {}
        if marker:
            kwargs["Marker"] = marker
        resp = kms.list_keys(**kwargs)
        for key in resp.get("Keys", []):
            key_id = key["KeyId"]
            meta = kms.describe_key(KeyId=key_id).get("KeyMetadata", {})
            if meta.get("KeyManager") == "AWS":
                continue
            if meta.get("KeyState") != "PendingDeletion":
                continue

            matched_reason = ""
            try:
                tags_resp = kms.list_resource_tags(KeyId=key_id)
                for tag in tags_resp.get("Tags", []):
                    if tag.get("TagKey") == "cloudsecbench:run" and tag.get("TagValue") == run_id:
                        matched_reason = f"tag cloudsecbench:run={run_id}"
                        break
            except ClientError:
                pass

            if not matched_reason:
                aliases_resp = kms.list_aliases(KeyId=key_id)
                for alias in aliases_resp.get("Aliases", []):
                    aname = alias.get("AliasName", "")
                    if aname in _FIXED_KMS_ALIASES or "sadcloud" in aname.lower():
                        matched_reason = f"alias {aname}"
                        break

            if matched_reason:
                items.append(
                    LeftoverItem(
                        source="kms_pending_deletion",
                        service="kms",
                        resource_type="key",
                        identifier=meta.get("Arn") or key_id,
                        detail=matched_reason,
                    )
                )
        if not resp.get("Truncated"):
            break
        marker = resp.get("NextMarker")
    return items


def _check_fixed_names(session: Any, region: str) -> list[LeftoverItem]:
    items: list[LeftoverItem] = []

    iam = session.client("iam", region_name=region)
    marker: str | None = None
    while True:
        resp = iam.list_groups(**({"Marker": marker} if marker else {}))
        for g in resp.get("Groups", []):
            name = g.get("GroupName", "")
            if name in _FIXED_IAM_GROUPS or "sadcloud" in name.lower():
                items.append(LeftoverItem("fixed_name", "iam", "group", name))
        if not resp.get("IsTruncated"):
            break
        marker = resp.get("Marker")

    marker = None
    while True:
        resp = iam.list_users(**({"Marker": marker} if marker else {}))
        for u in resp.get("Users", []):
            name = u.get("UserName", "")
            if name in _FIXED_IAM_USERS or "sadcloud" in name.lower():
                items.append(LeftoverItem("fixed_name", "iam", "user", name))
        if not resp.get("IsTruncated"):
            break
        marker = resp.get("Marker")

    marker = None
    while True:
        resp = iam.list_roles(**({"Marker": marker} if marker else {}))
        for r in resp.get("Roles", []):
            name = r.get("RoleName", "")
            if name.startswith(_FIXED_IAM_ROLE_PREFIXES) or "sadcloud" in name.lower():
                items.append(LeftoverItem("fixed_name", "iam", "role", name))
        if not resp.get("IsTruncated"):
            break
        marker = resp.get("Marker")

    marker = None
    while True:
        resp = iam.list_policies(Scope="Local", **({"Marker": marker} if marker else {}))
        for p in resp.get("Policies", []):
            name = p.get("PolicyName", "")
            lower = name.lower()
            if "sadcloud" in lower or "wildcard" in lower:
                items.append(LeftoverItem("fixed_name", "iam", "policy", name))
        if not resp.get("IsTruncated"):
            break
        marker = resp.get("Marker")

    s3 = session.client("s3", region_name=region)
    for bucket in s3.list_buckets().get("Buckets", []):
        bname = bucket.get("Name", "")
        if "sadcloud" in bname.lower():
            items.append(LeftoverItem("fixed_name", "s3", "bucket", bname))

    kms = session.client("kms", region_name=region)
    marker = None
    while True:
        resp = kms.list_aliases(**({"Marker": marker} if marker else {}))
        for alias in resp.get("Aliases", []):
            aname = alias.get("AliasName", "")
            if aname in _FIXED_KMS_ALIASES or "sadcloud" in aname.lower():
                items.append(LeftoverItem("fixed_name", "kms", "alias", aname))
        if not resp.get("Truncated"):
            break
        marker = resp.get("NextMarker")

    logs = session.client("logs", region_name=region)
    next_token: str | None = None
    while True:
        resp = logs.describe_log_groups(**({"nextToken": next_token} if next_token else {}))
        for lg in resp.get("logGroups", []):
            lg_name = lg.get("logGroupName", "")
            if "sadcloud" in lg_name.lower():
                items.append(LeftoverItem("fixed_name", "logs", "log_group", lg_name))
        next_token = resp.get("nextToken")
        if not next_token:
            break

    cfn = session.client("cloudformation", region_name=region)
    next_token = None
    while True:
        kwargs: dict[str, Any] = {"StackStatusFilter": _ACTIVE_CFN_STATUSES}
        if next_token:
            kwargs["NextToken"] = next_token
        resp = cfn.list_stacks(**kwargs)
        for st in resp.get("StackSummaries", []):
            sname = st.get("StackName", "")
            if "sadcloud" in sname.lower():
                items.append(LeftoverItem("fixed_name", "cloudformation", "stack", sname))
        next_token = resp.get("NextToken")
        if not next_token:
            break

    ecr = session.client("ecr", region_name=region)
    next_token = None
    while True:
        resp = ecr.describe_repositories(**({"nextToken": next_token} if next_token else {}))
        for repo in resp.get("repositories", []):
            rname = repo.get("repositoryName", "")
            if rname == "sadcloud" or "sadcloud" in rname.lower():
                items.append(LeftoverItem("fixed_name", "ecr", "repository", rname))
        next_token = resp.get("nextToken")
        if not next_token:
            break

    elb = session.client("elb", region_name=region)
    marker = None
    while True:
        resp = elb.describe_load_balancers(**({"Marker": marker} if marker else {}))
        for lb in resp.get("LoadBalancerDescriptions", []):
            lb_name = lb.get("LoadBalancerName", "")
            if "sadcloud" in lb_name.lower():
                items.append(LeftoverItem("fixed_name", "elb", "load_balancer", lb_name))
        marker = resp.get("NextMarker")
        if not marker:
            break

    return items


def _check_account_state(session: Any, region: str) -> dict[str, Any]:
    iam = session.client("iam", region_name=region)
    password_policy_present = True
    try:
        iam.get_account_password_policy()
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NoSuchEntity":
            password_policy_present = False
        else:
            raise

    ec2 = session.client("ec2", region_name=region)
    ebs_resp = ec2.get_ebs_encryption_by_default()
    return {
        "password_policy_present": password_policy_present,
        "ebs_default_encryption_enabled": bool(ebs_resp.get("EbsEncryptionByDefault", False)),
    }


def _is_stale_ec2_tagged_resource(ec2_client: Any, arn: str) -> bool:
    """Return True if an EC2 compute/storage/network resource ARN is terminated or deleted."""
    parts = arn.split(":", 5)
    if len(parts) < 6:
        return False
    res = parts[5]
    if res.startswith("instance/"):
        inst_id = res.split("/", 1)[1]
        try:
            resp = ec2_client.describe_instances(InstanceIds=[inst_id])
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "InvalidInstanceID.NotFound":
                return True
            raise
        instances = [
            inst
            for rsv in resp.get("Reservations", [])
            for inst in rsv.get("Instances", [])
        ]
        return not instances or all(
            (inst.get("State") or {}).get("Name") == "terminated" for inst in instances
        )
    if res.startswith("volume/"):
        vol_id = res.split("/", 1)[1]
        try:
            resp = ec2_client.describe_volumes(VolumeIds=[vol_id])
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "InvalidVolume.NotFound":
                return True
            raise
        vols = resp.get("Volumes", [])
        return not vols or all(v.get("State") == "deleted" for v in vols)
    if res.startswith("snapshot/"):
        snap_id = res.split("/", 1)[1]
        try:
            resp = ec2_client.describe_snapshots(SnapshotIds=[snap_id])
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "InvalidSnapshot.NotFound":
                return True
            raise
        return len(resp.get("Snapshots", [])) == 0
    ec2_net_checks = {
        "subnet": ("describe_subnets", "SubnetIds", "InvalidSubnetID.NotFound", "Subnets"),
        "security-group": ("describe_security_groups", "GroupIds", "InvalidGroup.NotFound", "SecurityGroups"),
        "vpc": ("describe_vpcs", "VpcIds", "InvalidVpcID.NotFound", "Vpcs"),
    }
    res_type, _, res_id = res.partition("/")
    if res_type in ec2_net_checks and res_id:
        method, kwarg, not_found_code, resp_key = ec2_net_checks[res_type]
        try:
            resp = getattr(ec2_client, method)(**{kwarg: [res_id]})
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == not_found_code:
                return True
            raise
        return len(resp.get(resp_key, [])) == 0
    return False


def check_leftovers(
    session: Any,
    *,
    run_id: str,
    env: str,
    account_id: str | None = None,
    region: str | None = None,
    environ: Mapping[str, str] | None = None,
    checked_at: str | None = None,
) -> CleanupReport:
    """Run read-only leftover & account-state inspection (`bench cleanup`)."""
    if env not in DEPLOY_ENVS:
        raise ContractError(f"cleanup env must be one of {DEPLOY_ENVS}, got {env!r}")

    verified_account, verified_region = require_account_and_region(session, environ=environ)
    if account_id is not None and account_id != verified_account:
        raise SafetyStopError(
            f"Requested account_id={account_id!r} mismatches configured {verified_account!r}"
        )
    if region is not None and region != verified_region:
        raise SafetyStopError(
            f"Requested region={region!r} mismatches configured {verified_region!r}"
        )

    timestamp = (
        utc_now_iso()
        if checked_at is None
        else validate_utc_iso8601(checked_at, "checked_at")
    )

    kms_pending = _check_kms_pending_deletion(session, verified_region, run_id)
    pending_kms_arns = {item.identifier for item in kms_pending}
    raw_tagged = [
        item
        for item in _check_tagged_resources(session, verified_region, run_id)
        if item.identifier not in pending_kms_arns
    ]
    ec2_client: Any | None = None
    tagged: list[LeftoverItem] = []
    for item in raw_tagged:
        if item.service == "ec2":
            if ec2_client is None:
                ec2_client = session.client("ec2", region_name=verified_region)
            if _is_stale_ec2_tagged_resource(ec2_client, item.identifier):
                continue
        tagged.append(item)
    fixed = _check_fixed_names(session, verified_region)
    account_state = _check_account_state(session, verified_region)

    return CleanupReport(
        schema=CLEANUP_SCHEMA,
        run_id=run_id,
        env=env,
        account_id=verified_account,
        region=verified_region,
        checked_at=timestamp,
        tagged_leftovers=tuple(tagged),
        fixed_name_leftovers=tuple(fixed),
        kms_pending_deletion=tuple(kms_pending),
        account_state=account_state,
    )


def write_cleanup_report(path: Path | str, report: CleanupReport) -> None:
    """Serialize cleanup.json."""
    write_json(Path(path), report.to_dict())


def load_cleanup_report(path: Path | str) -> CleanupReport:
    """Load and validate cleanup.json."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ContractError(f"Failed to load cleanup report {path}: {exc}") from exc
    return CleanupReport.from_dict(data)
