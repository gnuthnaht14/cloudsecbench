"""Stubber unit tests for batch 2 verify functions (cloudtrail, config, iam, ec2, elb)."""
from __future__ import annotations

import base64
import json
import unittest
from pathlib import Path

import boto3
from botocore.stub import Stubber

from benchmark.verify import cloudtrail, config, ec2, elb, iam, resolve
from harness.gt import load_ground_truth

REPO_ROOT = Path(__file__).resolve().parent.parent


def _session_with_stub(service: str):
    session = boto3.Session(region_name="ap-southeast-2")
    client = session.client(service)
    stubber = Stubber(client)

    def _client(name: str, **kwargs):
        if name == service:
            return client
        raise AssertionError(f"Unexpected client {name!r}")

    session.client = _client  # type: ignore[method-assign]
    return session, stubber


def _target(gt_id: str, *, arn: str | None = None, ids: tuple[str, ...] = ()) -> dict:
    return {
        "gt_id": gt_id,
        "env": "A1",
        "account_id": "111111111111",
        "region": "ap-southeast-2",
        "resources": [{"tf_address": "addr[0]", "tf_type": "t", "arn": arn, "ids": list(ids)}],
    }


class TestVerifyBatch2(unittest.TestCase):
    def test_all_50_corpus_entries_resolve(self) -> None:
        gt = load_ground_truth(
            REPO_ROOT / "benchmark" / "mappings" / "sadcloud_groundtruth.yaml",
            root=REPO_ROOT,
            check_repo=False,
        )
        corpus_entries = [e for e in gt.values() if e.corpus in ("mvp", "target")]
        self.assertEqual(len(corpus_entries), 50)
        for e in corpus_entries:
            self.assertIsNotNone(e.verify)
            self.assertTrue(callable(resolve(e.verify or "")))

    def test_cloudtrail_and_config_account_checks(self) -> None:
        t = _target("cloudtrail.not_configured")
        sess, st = _session_with_stub("cloudtrail")
        st.add_response("describe_trails", {"trailList": []}, {"includeShadowTrails": True})
        st.activate()
        self.assertTrue(cloudtrail.trail_is_not_configured(sess, t))

        sess, st = _session_with_stub("cloudtrail")
        st.add_response("describe_trails", {"trailList": [{"TrailARN": "arn:t1", "Name": "t1"}]}, {"includeShadowTrails": True})
        st.add_response("get_trail_status", {"IsLogging": True}, {"Name": "arn:t1"})
        st.activate()
        self.assertFalse(cloudtrail.logging_is_disabled(sess, t))

        sess, st = _session_with_stub("cloudtrail")
        st.add_response("describe_trails", {"trailList": [{"TrailARN": "arn:t1"}]}, {"includeShadowTrails": True})
        st.add_response(
            "get_event_selectors",
            {"EventSelectors": [{"ReadWriteType": "All", "DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3"]}]}]},
            {"TrailName": "arn:t1"},
        )
        st.activate()
        self.assertFalse(cloudtrail.s3_data_logging_is_disabled(sess, t))

        sess, st = _session_with_stub("config")
        st.add_response("describe_configuration_recorder_status", {"ConfigurationRecordersStatus": [{"name": "c", "recording": False}]})
        st.activate()
        self.assertTrue(config.recorder_is_not_recording(sess, _target("config.config_recorder_not_configured")))

        sess, st = _session_with_stub("config")
        st.add_response("describe_configuration_recorder_status", {"ConfigurationRecordersStatus": [{"name": "c", "recording": True}]})
        st.activate()
        self.assertFalse(config.recorder_is_not_recording(sess, _target("config.config_recorder_not_configured")))

    def test_iam_password_policy_and_roles_and_policies(self) -> None:
        t = _target("iam.password_policy_minimum_length")
        weak = {
            "MinimumPasswordLength": 8,
            "RequireLowercaseCharacters": False,
            "RequireNumbers": False,
            "RequireUppercaseCharacters": False,
            "RequireSymbols": False,
            "PasswordReusePrevention": 5,
            "ExpirePasswords": False,
        }
        for fn in (
            iam.password_min_length_below_14,
            iam.password_no_lowercase,
            iam.password_no_numbers,
            iam.password_no_uppercase,
            iam.password_no_symbols,
            iam.password_reuse_below_24,
            iam.password_max_age_over_90,
        ):
            sess, st = _session_with_stub("iam")
            st.add_response("get_account_password_policy", {"PasswordPolicy": weak})
            st.activate()
            self.assertTrue(fn(sess, t))

        strong = {
            "MinimumPasswordLength": 14,
            "RequireLowercaseCharacters": True,
            "RequireNumbers": True,
            "RequireUppercaseCharacters": True,
            "RequireSymbols": True,
            "PasswordReusePrevention": 24,
            "ExpirePasswords": True,
            "MaxPasswordAge": 90,
        }
        for fn in (
            iam.password_min_length_below_14,
            iam.password_no_lowercase,
            iam.password_no_numbers,
            iam.password_no_uppercase,
            iam.password_no_symbols,
            iam.password_reuse_below_24,
            iam.password_max_age_over_90,
        ):
            sess, st = _session_with_stub("iam")
            st.add_response("get_account_password_policy", {"PasswordPolicy": strong})
            st.activate()
            self.assertFalse(fn(sess, t))

        tr = _target("iam.assume_role_policy_allows_all", ids=("r1",))
        sess, st = _session_with_stub("iam")
        st.add_response(
            "get_role",
            {"Role": {"Path": "/", "RoleName": "r1", "RoleId": "AROA0123456789ABCDEFG", "Arn": "arn:aws:iam::111111111111:role/r1", "CreateDate": "2026-01-01T00:00:00Z", "AssumeRolePolicyDocument": json.dumps({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}}]})}},
        )
        st.activate()
        self.assertTrue(iam.role_trust_allows_all(sess, tr))

        sess, st = _session_with_stub("iam")
        st.add_response(
            "get_role",
            {"Role": {"Path": "/", "RoleName": "r1", "RoleId": "AROA0123456789ABCDEFG", "Arn": "arn:aws:iam::111111111111:role/r1", "CreateDate": "2026-01-01T00:00:00Z", "AssumeRolePolicyDocument": json.dumps({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111111111111:root"}, "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}]})}},
        )
        st.activate()
        self.assertFalse(iam.role_trust_missing_mfa(sess, tr))

        tp = _target("iam.admin_iam_policy", arn="arn:aws:iam::111111111111:policy/p1")
        sess, st = _session_with_stub("iam")
        st.add_response("get_policy", {"Policy": {"DefaultVersionId": "v1"}})
        st.add_response("get_policy_version", {"PolicyVersion": {"Document": json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})}})
        st.activate()
        self.assertTrue(iam.managed_policy_is_admin(sess, tp))

    def test_ec2_instances_sgs_and_elb(self) -> None:
        ti = _target("ec2.instance_with_public_ip", ids=("i-123",))
        sess, st = _session_with_stub("ec2")
        st.add_response("describe_instances", {"Reservations": [{"Instances": [{"InstanceId": "i-123", "PublicIpAddress": "1.2.3.4"}]}]})
        st.activate()
        self.assertTrue(ec2.instance_has_public_ip(sess, ti))

        sess, st = _session_with_stub("ec2")
        st.add_response("describe_instance_attribute", {"InstanceId": "i-123", "UserData": {"Value": base64.b64encode(b"password,AKIAIOSFODNN7EXAMPLE").decode()}})
        st.activate()
        self.assertTrue(ec2.instance_has_user_data_secrets(sess, ti))

        tsg = _target("ec2.sg", ids=("sg-1",))
        sess, st = _session_with_stub("ec2")
        st.add_response("describe_security_groups", {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]})
        st.activate()
        self.assertTrue(ec2.sg_opens_all_ports_to_all(sess, tsg))

        sess, st = _session_with_stub("ec2")
        st.add_response("describe_security_groups", {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 21, "ToPort": 25, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]})
        st.activate()
        self.assertTrue(ec2.sg_opens_port_range(sess, tsg))

        sess, st = _session_with_stub("ec2")
        st.add_response("describe_security_groups", {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "162.168.2.0/24"}, {"CidrIp": "162.168.2.0/25"}]}]}]})
        st.activate()
        self.assertTrue(ec2.sg_has_overlapping_cidrs(sess, tsg))

        sess, st = _session_with_stub("ec2")
        st.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        st.activate()
        self.assertTrue(ec2.sg_is_unused(sess, tsg))

        telb = _target("elb.no_access_logs", ids=("lb-1",))
        sess, st = _session_with_stub("elb")
        st.add_response("describe_load_balancer_attributes", {"LoadBalancerAttributes": {"AccessLog": {"Enabled": False}}})
        st.activate()
        self.assertTrue(elb.access_logs_are_disabled(sess, telb))

        sess, st = _session_with_stub("elb")
        st.add_response("describe_load_balancer_attributes", {"LoadBalancerAttributes": {"AccessLog": {"Enabled": True}}})
        st.activate()
        self.assertFalse(elb.access_logs_are_disabled(sess, telb))


if __name__ == "__main__":
    unittest.main()
