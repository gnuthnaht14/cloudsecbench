"""Unit tests for the CloudSploit adapter and capability/cloudsploit.yaml."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from harness.adapters import REGISTRY, cloudsploit
from harness.adapters.base import ScanContext
from harness.config import StepFailedError
from harness.gt import load_capability, load_ground_truth

REPO = Path(__file__).resolve().parent.parent


def _sample_cloudsploit() -> list[dict]:
    return [
        {
            "plugin": "openSSH",
            "category": "EC2",
            "title": "Open SSH",
            "description": "Determine if TCP port 22 for SSH is open to the public",
            "resource": "arn:aws:ec2:ap-southeast-2:111111111111:security-group/sg-12345678",
            "region": "ap-southeast-2",
            "status": "FAIL",
            "message": "Security group sg-12345678 allows 0.0.0.0/0 on port 22",
        },
        {
            "plugin": "openSSH",
            "category": "EC2",
            "title": "Open SSH",
            "description": "Determine if TCP port 22 for SSH is open to the public",
            "resource": "arn:aws:ec2:us-east-1:111111111111:security-group/sg-other",
            "region": "us-east-1",
            "status": "FAIL",
            "message": "Should be filtered out by region",
        },
        {
            "plugin": "bucketAllUsersPolicy",
            "category": "S3",
            "title": "S3 Bucket All Users Policy",
            "description": "Checks S3 bucket policy",
            "resource": "arn:aws:s3:::sadcloud-safe-bkt",
            "region": "Global",
            "status": "OK",
            "message": "Bucket policy is private",
        },
        {
            "plugin": "minPasswordLength",
            "category": "IAM",
            "title": "Minimum Password Length",
            "description": "Checks password policy",
            "resource": "N/A",
            "region": "Global",
            "status": "WARN",
            "message": "Password policy warning",
        },
        {
            "plugin": "configServiceEnabled",
            "category": "ConfigService",
            "title": "Config Service Enabled",
            "description": "Checks AWS Config",
            "resource": "N/A",
            "region": "ap-southeast-2",
            "status": "UNKNOWN",
            "message": "AccessDeniedException: User is not authorized to perform config:DescribeConfigurationRecorders",
        },
    ]


class TestCloudSploitAdapter(unittest.TestCase):
    def test_registry_and_no_gt_import_invariant(self) -> None:
        self.assertIn("cloudsploit", REGISTRY)
        self.assertIs(REGISTRY["cloudsploit"], cloudsploit)
        src = (REPO / "harness" / "adapters" / "cloudsploit.py").read_text(encoding="utf-8")
        self.assertNotIn("harness.gt", src)
        self.assertNotIn("sadcloud_groundtruth", src)

    def test_normalize_cloudsploit_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_dir = Path(tmp) / "raw" / "cloudsploit"
            raw_dir.mkdir(parents=True)
            (raw_dir / "cloudsploit.json").write_text(
                json.dumps(_sample_cloudsploit()),
                encoding="utf-8",
            )
            ctx = ScanContext(
                run_id="r20261125-1",
                env="A1",
                account_id="111111111111",
                region="ap-southeast-2",
                raw_dir=raw_dir,
            )
            findings, errors, dropped = cloudsploit.normalize_with_stats(raw_dir, ctx)

            self.assertEqual(dropped, 1)
            self.assertEqual(len(findings), 2)
            self.assertTrue(all(f.tool == "cloudsploit" and f.track == "runtime" for f in findings))
            self.assertTrue(all(f.tf_address is None for f in findings))

            self.assertEqual(findings[0].rule_id, "openSSH")
            self.assertEqual(findings[0].status, "FAIL")
            self.assertEqual(findings[0].resource_id, "sg-12345678")
            self.assertEqual(findings[0].region, "ap-southeast-2")

            self.assertEqual(findings[1].rule_id, "bucketAllUsersPolicy")
            self.assertEqual(findings[1].status, "PASS")
            self.assertEqual(findings[1].resource_id, "sadcloud-safe-bkt")
            self.assertEqual(findings[1].region, "global")

            self.assertEqual(len(errors), 1)
            self.assertEqual(errors[0].kind, "access_denied")
            self.assertEqual(errors[0].service, "config")
            self.assertEqual(errors[0].raw_ref, "raw/cloudsploit/cloudsploit.json#4")

    def test_run_success_crash_timeout_and_version_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_dir = Path(tmp) / "raw"
            ctx = ScanContext(
                run_id="r20261125-1",
                env="A1",
                account_id="111111111111",
                region="ap-southeast-2",
                raw_dir=raw_dir,
            )

            with self.assertRaises(StepFailedError):
                cloudsploit.run(ctx, version_fn=lambda: "00000000")

            res0 = cloudsploit.run(
                ctx,
                version_fn=lambda: "cf9cd42d",
                env_override={},
                runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr=""),
            )
            self.assertEqual(res0.exit_code, 0)
            self.assertEqual(res0.errors, ())

            res1 = cloudsploit.run(
                ctx,
                version_fn=lambda: "cf9cd42d",
                env_override={},
                runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, stdout="", stderr="boom"),
            )
            self.assertEqual(res1.exit_code, 1)
            self.assertEqual(len(res1.errors), 1)
            self.assertEqual(res1.errors[0].kind, "crash")

            def _timeout(cmd, **kw):
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=10)

            rest = cloudsploit.run(
                ctx,
                version_fn=lambda: "cf9cd42d",
                env_override={},
                runner=_timeout,
                timeout_seconds=10,
            )
            self.assertEqual(len(rest.errors), 1)
            self.assertEqual(rest.errors[0].kind, "timeout")

    def test_capability_cloudsploit_yaml_validates_against_gt(self) -> None:
        gt = load_ground_truth(check_repo=False)
        cap = load_capability(
            REPO / "benchmark" / "mappings" / "capability" / "cloudsploit.yaml",
            known_gt_ids=gt.keys(),
            expected_tool="cloudsploit",
        )
        self.assertEqual(cap.tool_version, cloudsploit.PINNED_VERSION)
        self.assertEqual(len(cap.checkable_ids()), 37)
        self.assertIn("s3.s3_public", cap.checkable_ids())
        self.assertIn("iam.assume_role_no_mfa", cap.checkable_ids())


if __name__ == "__main__":
    unittest.main()
