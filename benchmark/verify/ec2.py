"""Read-only EC2 ground-truth verification functions."""
from __future__ import annotations

from typing import Any

KNOWN_HIGH_RISK_PORTS = frozenset({22, 25, 53, 1433, 1521, 2049, 3306, 3389, 5432, 27017})


def _extract_sg_id(target: dict[str, Any]) -> str:
    resources = target.get("resources") or []
    if not resources:
        raise ValueError("ec2.sg_opens_known_port_to_all requires a target resource")
    ids = resources[0].get("ids") or []
    for item in ids:
        if isinstance(item, str) and item.startswith("sg-"):
            return item
    if ids:
        return str(ids[0])
    raise ValueError("Unable to determine security group ID from target resource")


def _has_wildcard_cidr(perm: dict[str, Any]) -> bool:
    for r in perm.get("IpRanges", []):
        if r.get("CidrIp") == "0.0.0.0/0":
            return True
    for r in perm.get("Ipv6Ranges", []):
        if r.get("CidrIpv6") == "::/0":
            return True
    return False


def _perm_exposes_known_port(perm: dict[str, Any]) -> bool:
    proto = str(perm.get("IpProtocol", ""))
    if proto == "-1":
        return True
    from_port = perm.get("FromPort")
    to_port = perm.get("ToPort")
    if from_port is None or to_port is None:
        return False
    return any(from_port <= port <= to_port for port in KNOWN_HIGH_RISK_PORTS)


def sg_opens_known_port_to_all(session: Any, target: dict[str, Any]) -> bool:
    """True if the target security group allows 0.0.0.0/0 or ::/0 on any known high-risk port."""
    sg_id = _extract_sg_id(target)
    region = target.get("region")
    ec2 = session.client("ec2", region_name=region) if region else session.client("ec2")
    resp = ec2.describe_security_groups(GroupIds=[sg_id])
    groups = resp.get("SecurityGroups") or []
    if not groups:
        raise LookupError(f"Security group {sg_id!r} not found")
    for perm in groups[0].get("IpPermissions", []):
        if _has_wildcard_cidr(perm) and _perm_exposes_known_port(perm):
            return True
    return False
