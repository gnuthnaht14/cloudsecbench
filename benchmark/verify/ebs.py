"""Read-only EBS ground-truth verification functions."""
from __future__ import annotations

from typing import Any

from benchmark.verify._policy import extract_first_id


def default_encryption_is_disabled(session: Any, target: dict[str, Any]) -> bool:
    """True if account-level default EBS encryption is disabled in target region."""
    region = target.get("region")
    ec2 = session.client("ec2", region_name=region) if region else session.client("ec2")
    resp = ec2.get_ebs_encryption_by_default()
    return not bool(resp["EbsEncryptionByDefault"])


def volume_is_unencrypted(session: Any, target: dict[str, Any]) -> bool:
    """True if the target EBS volume is not encrypted."""
    vol_id = extract_first_id(target, "ebs.volume_is_unencrypted")
    region = target.get("region")
    ec2 = session.client("ec2", region_name=region) if region else session.client("ec2")
    resp = ec2.describe_volumes(VolumeIds=[vol_id])
    volumes = resp.get("Volumes") or []
    if not volumes:
        raise ValueError(f"EBS volume {vol_id!r} not found")
    return not bool(volumes[0]["Encrypted"])


def snapshot_is_unencrypted(session: Any, target: dict[str, Any]) -> bool:
    """True if the target EBS snapshot is not encrypted."""
    snap_id = extract_first_id(target, "ebs.snapshot_is_unencrypted")
    region = target.get("region")
    ec2 = session.client("ec2", region_name=region) if region else session.client("ec2")
    resp = ec2.describe_snapshots(SnapshotIds=[snap_id])
    snapshots = resp.get("Snapshots") or []
    if not snapshots:
        raise ValueError(f"EBS snapshot {snap_id!r} not found")
    return not bool(snapshots[0]["Encrypted"])
