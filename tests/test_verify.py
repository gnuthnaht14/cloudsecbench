"""botocore.stub.Stubber tests for the M1 verify() functions."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import boto3
from botocore.stub import Stubber

from benchmark.verify import VerifyReport, load_verify_report, resolve, run_verify, write_verify_report
from harness.config import ContractError
from harness.gt import parse_ground_truth_doc
from harness.resource_index import IndexEntry, ResourceIndex, ResourceRecord


def _stub_session(service: str, region: str = "ap-southeast-2"):
    session = boto3.Session(region_name=region)
    client = session.client(service, region_name=region)
    stubber = Stubber(client)
    session.client = lambda svc, **kw: client  # type: ignore[method-assign]
    return session, stubber


class TestVerifyM1(unittest.TestCase):
    def test_s3_bucket_policy_is_public(self) -> None:
        fn = resolve("s3.bucket_policy_is_public")
        target = {
            "region": "ap-southeast-2",
            "resources": [{"ids": ["sadcloud-public-1"], "arn": "arn:aws:s3:::sadcloud-public-1"}],
        }

        s_true, st_true = _stub_session("s3")
        st_true.add_response(
            "get_bucket_policy_status", {"PolicyStatus": {"IsPublic": True}}, {"Bucket": "sadcloud-public-1"}
        )
        st_true.activate()
        self.assertTrue(fn(s_true, target))

        s_false, st_false = _stub_session("s3")
        st_false.add_client_error("get_bucket_policy_status", service_error_code="NoSuchBucketPolicy")
        st_false.activate()
        self.assertFalse(fn(s_false, target))

        s_err, st_err = _stub_session("s3")
        st_err.add_client_error("get_bucket_policy_status", service_error_code="AccessDenied")
        st_err.activate()
        with self.assertRaises(Exception):
            fn(s_err, target)

    def test_ec2_sg_opens_known_port_to_all(self) -> None:
        fn = resolve("ec2.sg_opens_known_port_to_all")
        target = {"region": "ap-southeast-2", "resources": [{"ids": ["sg-0abc123"]}]}

        s_true, st_true = _stub_session("ec2")
        st_true.add_response(
            "describe_security_groups",
            {
                "SecurityGroups": [
                    {
                        "GroupId": "sg-0abc123",
                        "IpPermissions": [
                            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
                        ],
                    }
                ]
            },
            {"GroupIds": ["sg-0abc123"]},
        )
        st_true.activate()
        self.assertTrue(fn(s_true, target))

        s_false, st_false = _stub_session("ec2")
        st_false.add_response(
            "describe_security_groups",
            {
                "SecurityGroups": [
                    {
                        "GroupId": "sg-0abc123",
                        "IpPermissions": [
                            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}
                        ],
                    }
                ]
            },
            {"GroupIds": ["sg-0abc123"]},
        )
        st_false.activate()
        self.assertFalse(fn(s_false, target))

        s_err, st_err = _stub_session("ec2")
        st_err.add_client_error("describe_security_groups", service_error_code="InvalidGroup.NotFound")
        st_err.activate()
        with self.assertRaises(Exception):
            fn(s_err, target)

    def test_kms_key_rotation_is_disabled(self) -> None:
        fn = resolve("kms.key_rotation_is_disabled")
        arn = "arn:aws:kms:ap-southeast-2:111111111111:key/key-1"
        target = {"region": "ap-southeast-2", "resources": [{"arn": arn, "ids": ["key-1"]}]}

        s_true, st_true = _stub_session("kms")
        st_true.add_response("get_key_rotation_status", {"KeyRotationEnabled": False}, {"KeyId": arn})
        st_true.activate()
        self.assertTrue(fn(s_true, target))

        s_false, st_false = _stub_session("kms")
        st_false.add_response("get_key_rotation_status", {"KeyRotationEnabled": True}, {"KeyId": arn})
        st_false.activate()
        self.assertFalse(fn(s_false, target))

        s_err, st_err = _stub_session("kms")
        st_err.add_client_error("get_key_rotation_status", service_error_code="NotFoundException")
        st_err.activate()
        with self.assertRaises(Exception):
            fn(s_err, target)

    def test_sns_topic_policy_is_world_accessible(self) -> None:
        fn = resolve("sns.topic_policy_is_world_accessible")
        arn = "arn:aws:sns:ap-southeast-2:111111111111:sadcloud-topic"
        target = {"region": "ap-southeast-2", "resources": [{"arn": arn, "ids": ["sadcloud-topic"]}]}

        world_policy = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "SNS:Subscribe", "Resource": arn}],
        })
        restricted_policy = json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "*"},
                    "Action": "SNS:Subscribe",
                    "Resource": arn,
                    "Condition": {"StringEquals": {"AWS:SourceOwner": "111111111111"}},
                }
            ],
        })

        s_true, st_true = _stub_session("sns")
        st_true.add_response("get_topic_attributes", {"Attributes": {"Policy": world_policy}}, {"TopicArn": arn})
        st_true.activate()
        self.assertTrue(fn(s_true, target))

        s_false, st_false = _stub_session("sns")
        st_false.add_response("get_topic_attributes", {"Attributes": {"Policy": restricted_policy}}, {"TopicArn": arn})
        st_false.activate()
        self.assertFalse(fn(s_false, target))

        s_err, st_err = _stub_session("sns")
        st_err.add_client_error("get_topic_attributes", service_error_code="NotFoundException")
        st_err.activate()
        with self.assertRaises(Exception):
            fn(s_err, target)

    def test_cloudtrail_log_file_validation_is_disabled(self) -> None:
        fn = resolve("cloudtrail.log_file_validation_is_disabled")
        arn = "arn:aws:cloudtrail:ap-southeast-2:111111111111:trail/sadcloud-trail"
        target = {"region": "ap-southeast-2", "resources": [{"arn": arn, "ids": ["sadcloud-trail"]}]}

        s_true, st_true = _stub_session("cloudtrail")
        st_true.add_response(
            "describe_trails", {"trailList": [{"Name": "sadcloud-trail", "LogFileValidationEnabled": False}]},
            {"trailNameList": [arn]},
        )
        st_true.activate()
        self.assertTrue(fn(s_true, target))

        s_false, st_false = _stub_session("cloudtrail")
        st_false.add_response(
            "describe_trails", {"trailList": [{"Name": "sadcloud-trail", "LogFileValidationEnabled": True}]},
            {"trailNameList": [arn]},
        )
        st_false.activate()
        self.assertFalse(fn(s_false, target))

        s_err, st_err = _stub_session("cloudtrail")
        st_err.add_response("describe_trails", {"trailList": []}, {"trailNameList": [arn]})
        st_err.activate()
        with self.assertRaises(LookupError):
            fn(s_err, target)

    def test_resolve_unknown_raises_and_run_verify_records_error_as_null(self) -> None:
        with self.assertRaises((ImportError, AttributeError, ValueError)):
            resolve("s3.nonexistent_fn")
        with self.assertRaises(ValueError):
            resolve("badref")

        gt = parse_ground_truth_doc(
            {
                "schema_version": 2,
                "findings": [
                    {
                        "id": "s3.s3_public",
                        "module": "modules/aws/s3",
                        "variable": "s3_public",
                        "scope": "resource",
                        "category": "public_access",
                        "basis": "cis",
                        "prowler": ["s3_bucket_public_access"],
                        "prowler_mapping": "sheet",
                        "deploy_status": "reported_ok",
                        "reproducible": "yes",
                        "corpus": "mvp",
                        "env_a_variant": "A1",
                        "resource": {
                            "type": "AWS::S3::Bucket",
                            "tf_address": "module.s3.aws_s3_bucket.public[0]",
                        },
                        "verify": "s3.bucket_policy_is_public",
                        "twin": "aws_s3_bucket.s3_public_twin[0]",
                    }
                ],
            }
        )
        idx = ResourceIndex(
            schema="cloudsecbench.resource_index/1",
            run_id="r20261124-1",
            env="A1",
            account_id="111111111111",
            region="ap-southeast-2",
            created_at="2026-11-24T09:00:00Z",
            entries={
                "s3.s3_public": IndexEntry(
                    scope="resource",
                    resources=(
                        ResourceRecord(
                            tf_address="module.s3.aws_s3_bucket.public[0]",
                            tf_type="aws_s3_bucket",
                            arn="arn:aws:s3:::sadcloud-1",
                            ids=("sadcloud-1",),
                        ),
                    ),
                )
            },
        )
        session, stubber = _stub_session("s3")
        stubber.add_client_error("get_bucket_policy_status", service_error_code="AccessDenied")
        stubber.activate()

        report = run_verify(session, idx, gt, checked_at="2026-11-24T09:05:00Z")
        entry = report.results["s3.s3_public"]
        self.assertIsNone(entry.value)
        self.assertIn("AccessDenied", entry.error or "")

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "verify.json"
            write_verify_report(path, report)
            loaded = load_verify_report(path)
            self.assertEqual(loaded, report)

        with self.assertRaises(ContractError) as ctx:
            VerifyReport.from_dict({"schema": "bad/1"})
        self.assertEqual(ctx.exception.exit_code, 2)


if __name__ == "__main__":
    unittest.main()
