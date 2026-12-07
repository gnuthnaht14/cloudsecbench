"""Stubber tests for report-only leftover check (`harness/cleanup.py`)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import boto3
from botocore.stub import Stubber

from harness.cleanup import (
    CleanupReport,
    check_leftovers,
    load_cleanup_report,
    write_cleanup_report,
)
from harness.config import ContractError, SafetyStopError


def _make_stubbed_session(
    *,
    account_id: str = "111111111111",
    region: str = "ap-southeast-2",
    tagged_arns: list[str] | None = None,
    kms_pending: bool = False,
    fixed_user: str | None = None,
    fixed_bucket: str | None = None,
    password_policy_exists: bool = False,
    ebs_encrypted: bool = False,
    ec2_setup: object = None,
) -> tuple[boto3.Session, list[Stubber]]:
    session = boto3.Session(region_name=region)
    clients: dict[str, object] = {}
    orig_client = session.client

    def cached_client(service_name: str, **kwargs):
        if service_name not in clients:
            clients[service_name] = orig_client(service_name, **kwargs)
        return clients[service_name]

    session.client = cached_client  # type: ignore[method-assign]
    stubbers: list[Stubber] = []

    def stub_for(service_name: str) -> Stubber:
        s = Stubber(cached_client(service_name, region_name=region))
        stubbers.append(s)
        return s

    sts_s = stub_for("sts")
    sts_s.add_response(
        "get_caller_identity",
        {"UserId": "AROA...", "Account": account_id, "Arn": f"arn:aws:sts::{account_id}:role/scan"},
        {},
    )

    tag_s = stub_for("resourcegroupstaggingapi")
    tag_s.add_response(
        "get_resources",
        {
            "ResourceTagMappingList": [{"ResourceARN": a} for a in (tagged_arns or [])],
            "PaginationToken": "",
        },
        {"TagFilters": [{"Key": "cloudsecbench:run", "Values": ["r20261124-1"]}]},
    )

    kms_s = stub_for("kms")
    if kms_pending:
        kms_s.add_response(
            "list_keys",
            {"Keys": [{"KeyId": "key-pending-1", "KeyArn": "arn:aws:kms:ap-southeast-2:111111111111:key/key-pending-1"}], "Truncated": False},
            {},
        )
        kms_s.add_response(
            "describe_key",
            {
                "KeyMetadata": {
                    "KeyId": "key-pending-1",
                    "Arn": "arn:aws:kms:ap-southeast-2:111111111111:key/key-pending-1",
                    "KeyState": "PendingDeletion",
                    "KeyManager": "CUSTOMER",
                }
            },
            {"KeyId": "key-pending-1"},
        )
        kms_s.add_response(
            "list_resource_tags",
            {"Tags": [{"TagKey": "cloudsecbench:run", "TagValue": "r20261124-1"}], "Truncated": False},
            {"KeyId": "key-pending-1"},
        )
    else:
        kms_s.add_response("list_keys", {"Keys": [], "Truncated": False}, {})

    kms_s.add_response("list_aliases", {"Aliases": [], "Truncated": False}, {})

    iam_s = stub_for("iam")
    iam_s.add_response("list_groups", {"Groups": [], "IsTruncated": False}, {})
    users = (
        [{"Path": "/", "UserName": fixed_user, "UserId": "AIDA0123456789ABCDEFG", "Arn": f"arn:aws:iam::{account_id}:user/{fixed_user}", "CreateDate": "2026-11-24T00:00:00Z"}]
        if fixed_user
        else []
    )
    iam_s.add_response("list_users", {"Users": users, "IsTruncated": False}, {})
    iam_s.add_response("list_roles", {"Roles": [], "IsTruncated": False}, {})
    iam_s.add_response("list_policies", {"Policies": [], "IsTruncated": False}, {"Scope": "Local"})
    if password_policy_exists:
        iam_s.add_response("get_account_password_policy", {"PasswordPolicy": {"MinimumPasswordLength": 14}}, {})
    else:
        iam_s.add_client_error("get_account_password_policy", service_error_code="NoSuchEntity")

    s3_s = stub_for("s3")
    buckets = [{"Name": fixed_bucket}] if fixed_bucket else []
    s3_s.add_response("list_buckets", {"Buckets": buckets}, {})

    logs_s = stub_for("logs")
    logs_s.add_response("describe_log_groups", {"logGroups": []}, {})

    cfn_s = stub_for("cloudformation")
    cfn_s.add_response("list_stacks", {"StackSummaries": []})

    ecr_s = stub_for("ecr")
    ecr_s.add_response("describe_repositories", {"repositories": []}, {})

    elb_s = stub_for("elb")
    elb_s.add_response("describe_load_balancers", {"LoadBalancerDescriptions": []}, {})

    ec2_s = stub_for("ec2")
    if callable(ec2_setup):
        ec2_setup(ec2_s)
    ec2_s.add_response("get_ebs_encryption_by_default", {"EbsEncryptionByDefault": ebs_encrypted}, {})

    for s in stubbers:
        s.activate()
    return session, stubbers


class TestCleanup(unittest.TestCase):
    def test_wrong_account_exits_3_before_any_scan(self) -> None:
        session = boto3.Session(region_name="ap-southeast-2")
        sts = session.client("sts", region_name="ap-southeast-2")
        stubber = Stubber(sts)
        stubber.add_response(
            "get_caller_identity",
            {"UserId": "AROA...", "Account": "999999999999", "Arn": "arn:aws:sts::999999999999:role/other"},
            {},
        )
        stubber.activate()
        session.client = lambda svc, **kw: sts  # type: ignore[method-assign]

        with self.assertRaises(SafetyStopError) as ctx:
            check_leftovers(
                session,
                run_id="r20261124-1",
                env="A1",
                environ={
                    "CLOUDSECBENCH_ACCOUNT_ID": "111111111111",
                    "CLOUDSECBENCH_REGION": "ap-southeast-2",
                },
            )
        self.assertEqual(ctx.exception.exit_code, 3)

    def test_missing_region_exits_3(self) -> None:
        session = boto3.Session(region_name="ap-southeast-2")
        with self.assertRaises(SafetyStopError) as ctx:
            check_leftovers(
                session,
                run_id="r20261124-1",
                env="A1",
                environ={"CLOUDSECBENCH_ACCOUNT_ID": "111111111111"},
            )
        self.assertEqual(ctx.exception.exit_code, 3)

    def test_clean_account_reports_empty_and_kms_pending_excluded_from_leftovers(self) -> None:
        session, stubbers = _make_stubbed_session(
            tagged_arns=["arn:aws:kms:ap-southeast-2:111111111111:key/key-pending-1"],
            kms_pending=True,
        )
        report = check_leftovers(
            session,
            run_id="r20261124-1",
            env="A1",
            environ={
                "CLOUDSECBENCH_ACCOUNT_ID": "111111111111",
                "CLOUDSECBENCH_REGION": "ap-southeast-2",
            },
            checked_at="2026-11-24T09:00:00Z",
        )
        for s in stubbers:
            s.assert_no_pending_responses()
        self.assertTrue(report.is_empty)
        self.assertEqual(len(report.kms_pending_deletion), 1)
        self.assertFalse(report.account_state["password_policy_present"])
        self.assertFalse(report.account_state["ebs_default_encryption_enabled"])

    def test_leftovers_detected_and_never_deleted(self) -> None:
        session, stubbers = _make_stubbed_session(
            tagged_arns=["arn:aws:s3:::sadcloudhetonlys3-123"],
            fixed_user="sadcloudInlineUser",
            fixed_bucket="sadcloud-logs",
            password_policy_exists=True,
            ebs_encrypted=True,
        )
        report = check_leftovers(
            session,
            run_id="r20261124-1",
            env="A1",
            environ={
                "CLOUDSECBENCH_ACCOUNT_ID": "111111111111",
                "CLOUDSECBENCH_REGION": "ap-southeast-2",
            },
            checked_at="2026-11-24T09:00:00Z",
        )
        for s in stubbers:
            s.assert_no_pending_responses()
        self.assertFalse(report.is_empty)
        self.assertEqual(len(report.tagged_leftovers), 1)
        self.assertEqual(len(report.fixed_name_leftovers), 2)
        self.assertTrue(report.account_state["password_policy_present"])
        self.assertTrue(report.account_state["ebs_default_encryption_enabled"])

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cleanup.json"
            write_cleanup_report(path, report)
            loaded = load_cleanup_report(path)
            self.assertEqual(loaded, report)

    def test_cleanup_contract_rejection_exit_2(self) -> None:
        with self.assertRaises(ContractError) as ctx:
            CleanupReport.from_dict({"schema": "bad/1"})
        self.assertEqual(ctx.exception.exit_code, 2)

    def test_stale_ec2_tags_excluded_while_active_ec2_kept(self) -> None:
        stale_arns = [
            "arn:aws:ec2:ap-southeast-2:111111111111:instance/i-terminated1",
            "arn:aws:ec2:ap-southeast-2:111111111111:volume/vol-gone1",
            "arn:aws:ec2:ap-southeast-2:111111111111:snapshot/snap-gone1",
        ]

        def setup_stale(ec2_s: Stubber) -> None:
            ec2_s.add_response(
                "describe_instances",
                {"Reservations": [{"Instances": [{"InstanceId": "i-terminated1", "State": {"Name": "terminated"}}]}]},
                {"InstanceIds": ["i-terminated1"]},
            )
            ec2_s.add_client_error("describe_volumes", service_error_code="InvalidVolume.NotFound")
            ec2_s.add_client_error("describe_snapshots", service_error_code="InvalidSnapshot.NotFound")

        session, stubbers = _make_stubbed_session(tagged_arns=stale_arns, ec2_setup=setup_stale)

        report = check_leftovers(
            session,
            run_id="r20261124-1",
            env="A1",
            environ={
                "CLOUDSECBENCH_ACCOUNT_ID": "111111111111",
                "CLOUDSECBENCH_REGION": "ap-southeast-2",
            },
            checked_at="2026-11-24T09:00:00Z",
        )
        for s in stubbers:
            s.assert_no_pending_responses()
        self.assertTrue(report.is_empty)
        self.assertEqual(len(report.tagged_leftovers), 0)

        active_arns = [
            "arn:aws:ec2:ap-southeast-2:111111111111:instance/i-running1",
            "arn:aws:ec2:ap-southeast-2:111111111111:volume/vol-avail1",
        ]

        def setup_active(ec2_s: Stubber) -> None:
            ec2_s.add_response(
                "describe_instances",
                {"Reservations": [{"Instances": [{"InstanceId": "i-running1", "State": {"Name": "running"}}]}]},
                {"InstanceIds": ["i-running1"]},
            )
            ec2_s.add_response(
                "describe_volumes",
                {"Volumes": [{"VolumeId": "vol-avail1", "State": "available"}]},
                {"VolumeIds": ["vol-avail1"]},
            )

        session2, stubbers2 = _make_stubbed_session(tagged_arns=active_arns, ec2_setup=setup_active)

        report2 = check_leftovers(
            session2,
            run_id="r20261124-1",
            env="A1",
            environ={
                "CLOUDSECBENCH_ACCOUNT_ID": "111111111111",
                "CLOUDSECBENCH_REGION": "ap-southeast-2",
            },
            checked_at="2026-11-24T09:00:00Z",
        )
        for s in stubbers2:
            s.assert_no_pending_responses()
        self.assertFalse(report2.is_empty)
        self.assertEqual(len(report2.tagged_leftovers), 2)

    def test_stale_ec2_network_tags_excluded_while_active_kept(self) -> None:
        stale_arns = [
            "arn:aws:ec2:ap-southeast-2:111111111111:subnet/subnet-gone1",
            "arn:aws:ec2:ap-southeast-2:111111111111:security-group/sg-gone1",
            "arn:aws:ec2:ap-southeast-2:111111111111:vpc/vpc-gone1",
        ]

        def setup_stale(ec2_s: Stubber) -> None:
            ec2_s.add_client_error("describe_subnets", service_error_code="InvalidSubnetID.NotFound")
            ec2_s.add_client_error("describe_security_groups", service_error_code="InvalidGroup.NotFound")
            ec2_s.add_client_error("describe_vpcs", service_error_code="InvalidVpcID.NotFound")

        session, stubbers = _make_stubbed_session(tagged_arns=stale_arns, ec2_setup=setup_stale)
        report = check_leftovers(
            session,
            run_id="r20261124-1",
            env="A1",
            environ={
                "CLOUDSECBENCH_ACCOUNT_ID": "111111111111",
                "CLOUDSECBENCH_REGION": "ap-southeast-2",
            },
            checked_at="2026-11-25T16:32:03Z",
        )
        for s in stubbers:
            s.assert_no_pending_responses()
        self.assertTrue(report.is_empty)
        self.assertEqual(len(report.tagged_leftovers), 0)

        active_arns = [
            "arn:aws:ec2:ap-southeast-2:111111111111:subnet/subnet-live1",
        ]

        def setup_active(ec2_s: Stubber) -> None:
            ec2_s.add_response(
                "describe_subnets",
                {"Subnets": [{"SubnetId": "subnet-live1"}]},
                {"SubnetIds": ["subnet-live1"]},
            )

        session2, stubbers2 = _make_stubbed_session(tagged_arns=active_arns, ec2_setup=setup_active)
        report2 = check_leftovers(
            session2,
            run_id="r20261124-1",
            env="A1",
            environ={
                "CLOUDSECBENCH_ACCOUNT_ID": "111111111111",
                "CLOUDSECBENCH_REGION": "ap-southeast-2",
            },
            checked_at="2026-11-25T16:32:03Z",
        )
        for s in stubbers2:
            s.assert_no_pending_responses()
        self.assertFalse(report2.is_empty)
        self.assertEqual(len(report2.tagged_leftovers), 1)


if __name__ == "__main__":
    unittest.main()
