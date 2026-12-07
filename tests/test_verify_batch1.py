"""Stubber unit tests for batch 1 read-only verify functions."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

import boto3
from botocore.stub import Stubber

from benchmark.verify import cloudwatch, ebs, ecr, kms, resolve, s3, ses, sqs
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


class TestVerifyBatch1(unittest.TestCase):
    def test_all_20_corpus_entries_resolve(self) -> None:
        gt = load_ground_truth(
            REPO_ROOT / "benchmark" / "mappings" / "sadcloud_groundtruth.yaml",
            root=REPO_ROOT,
            check_repo=False,
        )
        corpus_entries = [e for e in gt.values() if e.corpus in ("mvp", "target")]
        self.assertGreaterEqual(len(corpus_entries), 20)
        for e in corpus_entries:
            self.assertIsNotNone(e.verify)
            fn = resolve(e.verify or "")
            self.assertTrue(callable(fn))

    def test_s3_allows_cleartext_true_false_and_error(self) -> None:
        t = _target("s3.allow_cleartext", ids=("bkt",))
        sess, st = _session_with_stub("s3")
        st.add_client_error("get_bucket_policy", service_error_code="NoSuchBucketPolicy")
        st.activate()
        self.assertTrue(s3.allows_cleartext(sess, t))

        deny_ssl = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            }],
        })
        sess, st = _session_with_stub("s3")
        st.add_response("get_bucket_policy", {"Policy": deny_ssl}, {"Bucket": "bkt"})
        st.activate()
        self.assertFalse(s3.allows_cleartext(sess, t))

        sess, st = _session_with_stub("s3")
        st.add_client_error("get_bucket_policy", service_error_code="AccessDenied")
        st.activate()
        with self.assertRaises(Exception):
            s3.allows_cleartext(sess, t)

    def test_s3_logging_versioning_website(self) -> None:
        t = _target("s3.no_logging", ids=("bkt",))
        sess, st = _session_with_stub("s3")
        st.add_response("get_bucket_logging", {}, {"Bucket": "bkt"})
        st.activate()
        self.assertTrue(s3.logging_is_disabled(sess, t))

        sess, st = _session_with_stub("s3")
        st.add_response("get_bucket_logging", {"LoggingEnabled": {"TargetBucket": "dst", "TargetPrefix": "p/"}}, {"Bucket": "bkt"})
        st.activate()
        self.assertFalse(s3.logging_is_disabled(sess, t))

        sess, st = _session_with_stub("s3")
        st.add_response("get_bucket_versioning", {}, {"Bucket": "bkt"})
        st.activate()
        self.assertTrue(s3.versioning_is_disabled(sess, t))

        sess, st = _session_with_stub("s3")
        st.add_response("get_bucket_versioning", {"Status": "Enabled"}, {"Bucket": "bkt"})
        st.activate()
        self.assertFalse(s3.versioning_is_disabled(sess, t))

        sess, st = _session_with_stub("s3")
        st.add_response("get_bucket_website", {"IndexDocument": {"Suffix": "index.html"}}, {"Bucket": "bkt"})
        st.activate()
        self.assertTrue(s3.website_is_enabled(sess, t))

        sess, st = _session_with_stub("s3")
        st.add_client_error("get_bucket_website", service_error_code="NoSuchWebsiteConfiguration")
        st.activate()
        self.assertFalse(s3.website_is_enabled(sess, t))

    def test_kms_exposed_and_ebs_checks(self) -> None:
        tk = _target("kms.kms_key_exposed", arn="arn:aws:kms:ap-southeast-2:111111111111:key/k1")
        sess, st = _session_with_stub("kms")
        st.add_response("get_key_policy", {"Policy": json.dumps({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "kms:*"}]})})
        st.activate()
        self.assertTrue(kms.key_policy_is_exposed(sess, tk))

        sess, st = _session_with_stub("kms")
        st.add_response("get_key_policy", {"Policy": json.dumps({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111111111111:root"}}]})})
        st.activate()
        self.assertFalse(kms.key_policy_is_exposed(sess, tk))

        sess, st = _session_with_stub("ec2")
        st.add_response("get_ebs_encryption_by_default", {"EbsEncryptionByDefault": False})
        st.activate()
        self.assertTrue(ebs.default_encryption_is_disabled(sess, _target("ebs.ebs_default_encryption_disabled")))

        sess, st = _session_with_stub("ec2")
        st.add_response("get_ebs_encryption_by_default", {"EbsEncryptionByDefault": True})
        st.activate()
        self.assertFalse(ebs.default_encryption_is_disabled(sess, _target("ebs.ebs_default_encryption_disabled")))

        sess, st = _session_with_stub("ec2")
        st.add_response("describe_volumes", {"Volumes": [{"VolumeId": "vol-1", "Encrypted": False}]}, {"VolumeIds": ["vol-1"]})
        st.activate()
        self.assertTrue(ebs.volume_is_unencrypted(sess, _target("ebs.ebs_volume_unencrypted", ids=("vol-1",))))

        sess, st = _session_with_stub("ec2")
        st.add_response("describe_snapshots", {"Snapshots": [{"SnapshotId": "snap-1", "Encrypted": True}]}, {"SnapshotIds": ["snap-1"]})
        st.activate()
        self.assertFalse(ebs.snapshot_is_unencrypted(sess, _target("ebs.ebs_snapshot_unencrypted", ids=("snap-1",))))

    def test_sqs_ecr_cloudwatch_ses(self) -> None:
        tsqs = _target("sqs.queue_world_policy", ids=("https://sqs.ap-southeast-2.amazonaws.com/111111111111/q",))
        sess, st = _session_with_stub("sqs")
        st.add_response("get_queue_attributes", {"Attributes": {"Policy": json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*"}]})}})
        st.activate()
        self.assertTrue(sqs.queue_policy_is_world_accessible(sess, tsqs))

        sess, st = _session_with_stub("sqs")
        st.add_response("get_queue_attributes", {"Attributes": {}})
        st.activate()
        self.assertFalse(sqs.queue_policy_is_world_accessible(sess, tsqs))

        tecr = _target("ecr.ecr_scanning_disabled", ids=("my-repo",))
        sess, st = _session_with_stub("ecr")
        st.add_response("describe_repositories", {"repositories": [{"repositoryName": "my-repo", "imageScanningConfiguration": {"scanOnPush": False}}]})
        st.activate()
        self.assertTrue(ecr.scan_on_push_is_disabled(sess, tecr))

        sess, st = _session_with_stub("ecr")
        st.add_client_error("get_repository_policy", service_error_code="RepositoryPolicyNotFoundException")
        st.activate()
        self.assertFalse(ecr.repository_policy_is_public(sess, tecr))

        tcw = _target("cloudwatch.alarm_without_actions", ids=("my-alarm",))
        sess, st = _session_with_stub("cloudwatch")
        st.add_response("describe_alarms", {"MetricAlarms": [{"AlarmName": "my-alarm", "AlarmActions": []}]})
        st.activate()
        self.assertTrue(cloudwatch.alarm_has_no_actions(sess, tcw))

        sess, st = _session_with_stub("cloudwatch")
        st.add_response("describe_alarms", {"MetricAlarms": [{"AlarmName": "my-alarm", "AlarmActions": ["arn:aws:sns:ap-southeast-2:111111111111:t"]}]})
        st.activate()
        self.assertFalse(cloudwatch.alarm_has_no_actions(sess, tcw))

        tses = _target("ses.identity_world_policy", ids=("example.com",))
        sess, st = _session_with_stub("ses")
        st.add_response("list_identity_policies", {"PolicyNames": ["p1"]}, {"Identity": "example.com"})
        st.add_response(
            "get_identity_policies",
            {"Policies": {"p1": json.dumps({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}}]})}},
            {"Identity": "example.com", "PolicyNames": ["p1"]},
        )
        st.activate()
        self.assertTrue(ses.identity_policy_is_world_accessible(sess, tses))

        sess, st = _session_with_stub("ses")
        st.add_response("list_identity_policies", {"PolicyNames": []}, {"Identity": "example.com"})
        st.activate()
        self.assertFalse(ses.identity_policy_is_world_accessible(sess, tses))


if __name__ == "__main__":
    unittest.main()
