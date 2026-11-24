"""Unit tests for resource_index builder and Terraform show -json wrapper."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from harness.config import ContractError
from harness.gt import parse_ground_truth_doc
from harness.resource_index import (
    MissingResourceError,
    ResourceIndex,
    build_resource_index,
    load_resource_index,
    write_resource_index,
)
from harness.terraform import extract_state_resources, show_json


def _gt_doc() -> dict:
    return {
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
            },
            {
                "id": "ec2.security_group_opens_known_port_to_all",
                "module": "modules/aws/ec2",
                "variable": "security_group_opens_known_port_to_all",
                "scope": "resource",
                "category": "network_exposure",
                "basis": "cis",
                "prowler": ["ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22"],
                "prowler_mapping": "sheet",
                "deploy_status": "reported_ok",
                "reproducible": "yes",
                "corpus": "mvp",
                "env_a_variant": "A1",
                "resource": {
                    "type": "AWS::EC2::SecurityGroup",
                    "tf_address": "module.ec2.aws_security_group.known_port_to_all[0]",
                },
                "verify": "ec2.sg_opens_known_port_to_all",
                "twin": "aws_security_group.security_group_opens_known_port_to_all_twin[0]",
            },
            {
                "id": "kms.key_rotation_disabled",
                "module": "modules/aws/kms",
                "variable": "key_rotation_disabled",
                "scope": "resource",
                "category": "key_management",
                "basis": "cis",
                "prowler": ["kms_cmk_rotation_enabled"],
                "prowler_mapping": "sheet",
                "deploy_status": "reported_ok",
                "reproducible": "yes",
                "corpus": "mvp",
                "env_a_variant": "A1",
                "resource": {
                    "type": "AWS::KMS::Key",
                    "tf_address": "module.kms.aws_kms_key.main[0]",
                },
                "verify": "kms.key_rotation_is_disabled",
                "twin": "aws_kms_key.key_rotation_disabled_twin[0]",
            },
            {
                "id": "sns.topic_world_policy",
                "module": "modules/aws/sns",
                "variable": "topic_world_policy",
                "scope": "resource",
                "category": "public_access",
                "basis": "cis",
                "prowler": ["sns_topics_not_publicly_accessible"],
                "prowler_mapping": "added",
                "deploy_status": "reported_ok",
                "reproducible": "yes",
                "corpus": "mvp",
                "env_a_variant": "A1",
                "resource": {
                    "type": "AWS::SNS::Topic",
                    "tf_address": "module.sns.aws_sns_topic.main[0]",
                },
                "verify": "sns.topic_policy_is_world_accessible",
                "twin": "aws_sns_topic.topic_world_policy_twin[0]",
            },
            {
                "id": "cloudtrail.no_log_file_validation",
                "module": "modules/aws/cloudtrail",
                "variable": "no_log_file_validation",
                "scope": "resource",
                "category": "logging_monitoring",
                "basis": "cis",
                "prowler": ["cloudtrail_log_file_validation_enabled"],
                "prowler_mapping": "sheet",
                "deploy_status": "reported_ok",
                "reproducible": "yes",
                "corpus": "mvp",
                "env_a_variant": "A1",
                "resource": {
                    "type": "AWS::CloudTrail::Trail",
                    "tf_address": "module.cloudtrail.aws_cloudtrail.main[0]",
                },
                "verify": "cloudtrail.log_file_validation_is_disabled",
                "twin": "aws_cloudtrail.no_log_file_validation_twin[0]",
            },
            {
                "id": "cloudtrail.not_configured",
                "module": "modules/aws/cloudtrail",
                "variable": "not_configured",
                "scope": "account",
                "category": "logging_monitoring",
                "basis": "cis",
                "prowler": ["cloudtrail_multi_region_enabled"],
                "prowler_mapping": "sheet",
                "deploy_status": "reported_ok",
                "reproducible": "yes",
                "corpus": "target",
                "env_a_variant": "A2",
                "resource": {
                    "type": "AWS::CloudTrail::Trail",
                    "tf_address": None,
                },
                "verify": "cloudtrail.no_trail_configured",
                "twin": "aws_cloudtrail.not_configured_twin[0]",
            },
        ],
    }


def _env_a_state_json() -> dict:
    return {
        "format_version": "1.0",
        "values": {
            "root_module": {
                "resources": [],
                "child_modules": [
                    {
                        "address": "module.s3",
                        "resources": [
                            {
                                "address": "module.s3.aws_s3_bucket.public[0]",
                                "mode": "managed",
                                "type": "aws_s3_bucket",
                                "values": {
                                    "id": "sadcloudhetonlys3-abc123",
                                    "bucket": "sadcloudhetonlys3-abc123",
                                    "arn": "arn:aws:s3:::sadcloudhetonlys3-abc123",
                                    "name": "",
                                },
                            }
                        ],
                    },
                    {
                        "address": "module.ec2",
                        "resources": [
                            {
                                "address": "module.ec2.aws_security_group.known_port_to_all[0]",
                                "mode": "managed",
                                "type": "aws_security_group",
                                "values": {
                                    "id": "sg-0123456789abcdef0",
                                    "name": "sadcloud-known_port_to_all",
                                    "arn": "arn:aws:ec2:ap-southeast-2:111111111111:security-group/sg-0123456789abcdef0",
                                },
                            }
                        ],
                    },
                    {
                        "address": "module.kms",
                        "resources": [
                            {
                                "address": "module.kms.aws_kms_key.main[0]",
                                "mode": "managed",
                                "type": "aws_kms_key",
                                "values": {
                                    "id": "1234abcd-12ab-34cd-56ef-1234567890ab",
                                    "key_id": "1234abcd-12ab-34cd-56ef-1234567890ab",
                                    "arn": "arn:aws:kms:ap-southeast-2:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab",
                                },
                            }
                        ],
                    },
                    {
                        "address": "module.sns",
                        "resources": [
                            {
                                "address": "module.sns.aws_sns_topic.main[0]",
                                "mode": "managed",
                                "type": "aws_sns_topic",
                                "values": {
                                    "id": "arn:aws:sns:ap-southeast-2:111111111111:sadcloud-topic",
                                    "name": "sadcloud-topic",
                                    "arn": "arn:aws:sns:ap-southeast-2:111111111111:sadcloud-topic",
                                },
                            }
                        ],
                    },
                    {
                        "address": "module.cloudtrail",
                        "resources": [
                            {
                                "address": "module.cloudtrail.aws_cloudtrail.main[0]",
                                "mode": "managed",
                                "type": "aws_cloudtrail",
                                "values": {
                                    "id": "sadcloud-trail",
                                    "name": "sadcloud-trail",
                                    "arn": "arn:aws:cloudtrail:ap-southeast-2:111111111111:trail/sadcloud-trail",
                                },
                            }
                        ],
                    },
                ],
            }
        },
    }


def _env_b_state_json() -> dict:
    return {
        "format_version": "1.0",
        "values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_s3_bucket.s3_public_twin[0]",
                        "mode": "managed",
                        "type": "aws_s3_bucket",
                        "values": {
                            "id": "envb-s3-public-twin",
                            "bucket": "envb-s3-public-twin",
                            "arn": "arn:aws:s3:::envb-s3-public-twin",
                        },
                    }
                ],
                "child_modules": [],
            }
        },
    }


class TestResourceIndex(unittest.TestCase):
    def setUp(self) -> None:
        self.gt = parse_ground_truth_doc(_gt_doc())

    def test_build_resource_index_all_5_m1_types(self) -> None:
        m1_ids = [
            "s3.s3_public",
            "ec2.security_group_opens_known_port_to_all",
            "kms.key_rotation_disabled",
            "sns.topic_world_policy",
            "cloudtrail.no_log_file_validation",
        ]
        idx = build_resource_index(
            _env_a_state_json(),
            self.gt,
            run_id="r20261124-1",
            env="A1",
            account_id="111111111111",
            region="ap-southeast-2",
            enabled_ids=m1_ids,
            created_at="2026-11-24T08:00:00Z",
        )
        self.assertEqual(set(idx.entries), set(m1_ids))

        s3_rec = idx.entries["s3.s3_public"].resources[0]
        self.assertEqual(s3_rec.tf_address, "module.s3.aws_s3_bucket.public[0]")
        self.assertEqual(s3_rec.arn, "arn:aws:s3:::sadcloudhetonlys3-abc123")
        # Deduplicated and empty `name` dropped
        self.assertEqual(s3_rec.ids, ("sadcloudhetonlys3-abc123",))

        ec2_rec = idx.entries["ec2.security_group_opens_known_port_to_all"].resources[0]
        self.assertEqual(ec2_rec.ids, ("sg-0123456789abcdef0", "sadcloud-known_port_to_all"))

        kms_rec = idx.entries["kms.key_rotation_disabled"].resources[0]
        self.assertEqual(kms_rec.ids, ("1234abcd-12ab-34cd-56ef-1234567890ab",))

        sns_rec = idx.entries["sns.topic_world_policy"].resources[0]
        self.assertEqual(
            sns_rec.ids,
            ("arn:aws:sns:ap-southeast-2:111111111111:sadcloud-topic", "sadcloud-topic"),
        )

        ct_rec = idx.entries["cloudtrail.no_log_file_validation"].resources[0]
        self.assertEqual(ct_rec.ids, ("sadcloud-trail",))

        # Exact ARN / ID matching
        self.assertTrue(s3_rec.matches_finding("arn:aws:s3:::sadcloudhetonlys3-abc123", None))
        self.assertTrue(s3_rec.matches_finding(None, "sadcloudhetonlys3-abc123"))
        self.assertFalse(s3_rec.matches_finding("arn:aws:s3:::other", "other"))

    def test_env_b_uses_twin_address(self) -> None:
        idx = build_resource_index(
            _env_b_state_json(),
            self.gt,
            run_id="r20261124-1",
            env="B",
            account_id="111111111111",
            region="ap-southeast-2",
            enabled_ids=["s3.s3_public"],
            created_at="2026-11-24T08:00:00Z",
        )
        rec = idx.entries["s3.s3_public"].resources[0]
        self.assertEqual(rec.tf_address, "aws_s3_bucket.s3_public_twin[0]")
        self.assertEqual(rec.ids, ("envb-s3-public-twin",))

    def test_absence_type_gives_empty_resources(self) -> None:
        idx = build_resource_index(
            _env_a_state_json(),
            self.gt,
            run_id="r20261124-1",
            env="A2",
            account_id="111111111111",
            region="ap-southeast-2",
            enabled_ids=["cloudtrail.not_configured"],
            created_at="2026-11-24T08:00:00Z",
        )
        self.assertEqual(idx.entries["cloudtrail.not_configured"].resources, ())

    def test_missing_address_raises_step_failed(self) -> None:
        empty_state = {"values": {"root_module": {"resources": [], "child_modules": []}}}
        with self.assertRaises(MissingResourceError) as ctx:
            build_resource_index(
                empty_state,
                self.gt,
                run_id="r20261124-1",
                env="A1",
                account_id="111111111111",
                region="ap-southeast-2",
                enabled_ids=["s3.s3_public"],
            )
        self.assertEqual(ctx.exception.exit_code, 1)

    def test_roundtrip_and_contract_rejection_exit_2(self) -> None:
        idx = build_resource_index(
            _env_b_state_json(),
            self.gt,
            run_id="r20261124-1",
            env="B",
            account_id="111111111111",
            region="ap-southeast-2",
            enabled_ids=["s3.s3_public"],
            created_at="2026-11-24T08:00:00Z",
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "resource_index.json"
            write_resource_index(path, idx)
            loaded = load_resource_index(path)
            self.assertEqual(loaded, idx)

        bad_schema = idx.to_dict()
        bad_schema["schema"] = "cloudsecbench.resource_index/99"
        with self.assertRaises(ContractError) as ctx:
            ResourceIndex.from_dict(bad_schema)
        self.assertEqual(ctx.exception.exit_code, 2)

        bad_time = idx.to_dict()
        bad_time["created_at"] = "2026-11-24T08:00:00"
        with self.assertRaises(ContractError):
            ResourceIndex.from_dict(bad_time)

    def test_terraform_show_json_and_extract_resources(self) -> None:
        def ok_runner(cmd, cwd, capture_output, text, check):
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps(_env_b_state_json()), stderr=""
            )

        data = show_json(Path("."), runner=ok_runner)
        resources = extract_state_resources(data)
        self.assertIn("aws_s3_bucket.s3_public_twin[0]", resources)


if __name__ == "__main__":
    unittest.main()
