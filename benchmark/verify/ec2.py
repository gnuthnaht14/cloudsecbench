"""Read-only EC2 ground-truth verification functions."""
from __future__ import annotations

import base64
import ipaddress
import re
from typing import Any

from benchmark.verify._policy import extract_first_id

KNOWN_HIGH_RISK_PORTS = frozenset({22, 25, 53, 1433, 1521, 2049, 3306, 3389, 5432, 27017})
_AKIA_RE = re.compile(r"AKIA[0-9A-Z]{16}")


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


def _describe_sg(session: Any, target: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    sg_id = _extract_sg_id(target)
    region = target.get("region")
    ec2 = session.client("ec2", region_name=region) if region else session.client("ec2")
    resp = ec2.describe_security_groups(GroupIds=[sg_id])
    groups = resp.get("SecurityGroups") or []
    if not groups:
        raise LookupError(f"Security group {sg_id!r} not found")
    return sg_id, groups[0]


def instance_has_public_ip(session: Any, target: dict[str, Any]) -> bool:
    """True if the target EC2 instance currently has a PublicIpAddress assigned."""
    inst_id = extract_first_id(target, "ec2.instance_has_public_ip")
    region = target.get("region")
    ec2 = session.client("ec2", region_name=region) if region else session.client("ec2")
    resp = ec2.describe_instances(InstanceIds=[inst_id])
    instances = [
        inst
        for res in (resp.get("Reservations") or [])
        for inst in (res.get("Instances") or [])
    ]
    if not instances:
        raise LookupError(f"EC2 instance {inst_id!r} not found")
    return bool(instances[0].get("PublicIpAddress"))


def instance_has_user_data_secrets(session: Any, target: dict[str, Any]) -> bool:
    """True if the target EC2 instance userData contains secret/AKIA indicators."""
    inst_id = extract_first_id(target, "ec2.instance_has_user_data_secrets")
    region = target.get("region")
    ec2 = session.client("ec2", region_name=region) if region else session.client("ec2")
    resp = ec2.describe_instance_attribute(InstanceId=inst_id, Attribute="userData")
    b64 = (resp.get("UserData") or {}).get("Value")
    if not b64:
        return False
    decoded = base64.b64decode(b64).decode("utf-8", errors="replace")
    return bool(_AKIA_RE.search(decoded) or "password" in decoded.lower())


def sg_opens_all_ports_to_all(session: Any, target: dict[str, Any]) -> bool:
    """True if the target SG allows 0.0.0.0/0 or ::/0 on all protocols/ports (-1)."""
    _, sg = _describe_sg(session, target)
    return any(
        _has_wildcard_cidr(p) and str(p.get("IpProtocol", "")) == "-1"
        for p in sg.get("IpPermissions", [])
    )


def sg_opens_all_ports_to_self(session: Any, target: dict[str, Any]) -> bool:
    """True if the target SG opens all ports (-1) to itself or wildcard CIDR."""
    sg_id, sg = _describe_sg(session, target)
    for p in sg.get("IpPermissions", []):
        if str(p.get("IpProtocol", "")) != "-1":
            continue
        if _has_wildcard_cidr(p):
            return True
        if any(pair.get("GroupId") == sg_id for pair in p.get("UserIdGroupPairs", [])):
            return True
    return False


def sg_opens_icmp_to_all(session: Any, target: dict[str, Any]) -> bool:
    """True if the target SG allows ICMP (or -1) from 0.0.0.0/0 or ::/0."""
    _, sg = _describe_sg(session, target)
    return any(
        _has_wildcard_cidr(p) and str(p.get("IpProtocol", "")).lower() in ("icmp", "icmpv6", "-1")
        for p in sg.get("IpPermissions", [])
    )


def sg_opens_plaintext_port(session: Any, target: dict[str, Any]) -> bool:
    """True if the target SG exposes FTP (21) or Telnet (23) to 0.0.0.0/0 or ::/0."""
    _, sg = _describe_sg(session, target)
    for p in sg.get("IpPermissions", []):
        if not _has_wildcard_cidr(p):
            continue
        proto = str(p.get("IpProtocol", ""))
        if proto == "-1":
            return True
        fp, tp = p.get("FromPort"), p.get("ToPort")
        if fp is not None and tp is not None and any(fp <= port <= tp for port in (21, 23)):
            return True
    return False


def sg_opens_port_range(session: Any, target: dict[str, Any]) -> bool:
    """True if the target SG opens a multi-port range (ToPort > FromPort) to 0.0.0.0/0 or ::/0."""
    _, sg = _describe_sg(session, target)
    for p in sg.get("IpPermissions", []):
        if not _has_wildcard_cidr(p):
            continue
        fp, tp = p.get("FromPort"), p.get("ToPort")
        if fp is not None and tp is not None and tp > fp:
            return True
    return False


def sg_opens_port_to_all(session: Any, target: dict[str, Any]) -> bool:
    """True if the target SG has any ingress rule open to 0.0.0.0/0 or ::/0."""
    _, sg = _describe_sg(session, target)
    return any(_has_wildcard_cidr(p) for p in sg.get("IpPermissions", []))


def sg_whitelists_public_cidr(session: Any, target: dict[str, Any]) -> bool:
    """True if the target SG has any public (non-private) IPv4 ingress CIDR."""
    _, sg = _describe_sg(session, target)
    for p in sg.get("IpPermissions", []):
        for r in p.get("IpRanges", []):
            cidr = r.get("CidrIp")
            if not cidr:
                continue
            net = ipaddress.ip_network(cidr, strict=False)
            if cidr == "0.0.0.0/0" or net.is_global:
                return True
    return False


def sg_is_unused(session: Any, target: dict[str, Any]) -> bool:
    """True if the target SG is not attached to any network interface."""
    sg_id = _extract_sg_id(target)
    region = target.get("region")
    ec2 = session.client("ec2", region_name=region) if region else session.client("ec2")
    resp = ec2.describe_network_interfaces(Filters=[{"Name": "group-id", "Values": [sg_id]}])
    return len(resp.get("NetworkInterfaces") or []) == 0


def sg_has_loopback_cidr(session: Any, target: dict[str, Any]) -> bool:
    """True if the target SG allows ingress from loopback 127.0.0.0/8."""
    _, sg = _describe_sg(session, target)
    loopback = ipaddress.ip_network("127.0.0.0/8")
    for p in sg.get("IpPermissions", []):
        for r in p.get("IpRanges", []):
            cidr = r.get("CidrIp")
            if cidr and ipaddress.ip_network(cidr, strict=False).overlaps(loopback):
                return True
    return False


def sg_has_zero_network_cidr(session: Any, target: dict[str, Any]) -> bool:
    """True if the target SG allows ingress from 0.0.0.0/8."""
    _, sg = _describe_sg(session, target)
    for p in sg.get("IpPermissions", []):
        for r in p.get("IpRanges", []):
            if r.get("CidrIp") == "0.0.0.0/8":
                return True
    return False


def sg_has_overlapping_cidrs(session: Any, target: dict[str, Any]) -> bool:
    """True if the target SG contains overlapping IPv4 ingress CIDRs."""
    _, sg = _describe_sg(session, target)
    nets = [
        ipaddress.ip_network(r["CidrIp"], strict=False)
        for p in sg.get("IpPermissions", [])
        for r in p.get("IpRanges", [])
        if r.get("CidrIp")
    ]
    for i in range(len(nets)):
        for j in range(i + 1, len(nets)):
            if nets[i].overlaps(nets[j]):
                return True
    return False

