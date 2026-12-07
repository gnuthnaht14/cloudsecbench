"""Unit tests for the Steampipe/Powerpipe adapter and capability/steampipe.yaml."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from harness.adapters import REGISTRY, steampipe
from harness.adapters.base import ScanContext
from harness.config import StepFailedError
from harness.gt import load_capability, load_ground_truth

REPO = Path(__file__).resolve().parent.parent


def _sample_powerpipe() -> dict:
    return {
        "group_id": "aws_compliance.benchmark.all_controls",
        "groups": [
            {
                "group_id": "aws_compliance.benchmark.all_controls_s3",
                "controls": [
                    {
                        "control_id": "aws_compliance.control.s3_bucket_policy_restrict_public_access",
                        "results": [
                            {
                                "status": "alarm",
                                "reason": "Bucket policy allows public access.",
                                "resource": "arn:aws:s3:::sadcloud-public-bkt",
                                "dimensions": [
                                    {"key": "account_id", "value": "111111111111"}
                                ],
                            },
                            {
                                "status": "ok",
                                "reason": "Bucket policy restricts public access.",
                                "resource": "arn:aws:s3:::sadcloud-safe-bkt",
                                "dimensions": [
                                    {"key": "account_id", "value": "111111111111"}
                                ],
                            },
                        ],
                    }
                ],
            },
            {
                "group_id": "aws_compliance.benchmark.all_controls_iam",
                "controls": [
                    {
                        "control_id": "aws_compliance.control.iam_account_password_policy_min_length_14",
                        "results": [
                            {
                                "status": "alarm",
                                "reason": "Password policy minimum length < 14.",
                                "resource": "arn:aws:::111111111111",
                                "dimensions": [
                                    {"key": "account_id", "value": "111111111111"}
                                ],
                            }
                        ],
                    },
                    {
                        "control_id": "aws_compliance.control.iam_access_analyzer_enabled",
                        "results": [
                            {
                                "status": "error",
                                "reason": "aws: operation error AccessAnalyzer: ListAnalyzers AccessDeniedException",
                                "resource": "arn:aws::ap-southeast-2:111111111111",
                                "dimensions": [
                                    {"key": "region", "value": "ap-southeast-2"},
                                    {"key": "account_id", "value": "111111111111"},
                                ],
                            },
                            {
                                "status": "skip",
                                "reason": "ap-southeast-7 region is disabled.",
                                "resource": "arn:aws::ap-southeast-7:111111111111",
                                "dimensions": [
                                    {"key": "region", "value": "ap-southeast-7"},
                                    {"key": "account_id", "value": "111111111111"},
                                ],
                            },
                            {
                                "status": "info",
                                "reason": "Informational result.",
                                "resource": "arn:aws:iam::111111111111:root",
                                "dimensions": [
                                    {"key": "account_id", "value": "111111111111"}
                                ],
                            },
                        ],
                    },
                ],
            },
        ],
    }


class TestSteampipeAdapter(unittest.TestCase):
    def test_registry_and_no_gt_import_invariant(self) -> None:
        self.assertIn("steampipe", REGISTRY)
        self.assertIs(REGISTRY["steampipe"], steampipe)
        src = (REPO / "harness" / "adapters" / "steampipe.py").read_text(encoding="utf-8")
        self.assertNotIn("harness.gt", src)
        self.assertNotIn("sadcloud_groundtruth", src)

    def test_normalize_powerpipe_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_dir = Path(tmp) / "raw" / "steampipe"
            raw_dir.mkdir(parents=True)
            (raw_dir / "powerpipe.json").write_text(
                json.dumps(_sample_powerpipe()),
                encoding="utf-8",
            )
            ctx = ScanContext(
                run_id="r20261125-1",
                env="A1",
                account_id="111111111111",
                region="ap-southeast-2",
                raw_dir=raw_dir,
            )
            findings, errors, dropped = steampipe.normalize_with_stats(raw_dir, ctx)

            self.assertEqual(dropped, 1)
            self.assertEqual(len(findings), 3)
            self.assertTrue(all(f.tool == "steampipe" and f.track == "runtime" for f in findings))
            self.assertTrue(all(f.tf_address is None for f in findings))

            s3_fail = findings[0]
            self.assertEqual(s3_fail.rule_id, "s3_bucket_policy_restrict_public_access")
            self.assertEqual(s3_fail.status, "FAIL")
            self.assertEqual(s3_fail.resource_arn, "arn:aws:s3:::sadcloud-public-bkt")
            self.assertEqual(s3_fail.resource_id, "sadcloud-public-bkt")
            self.assertEqual(s3_fail.region, "global")

            self.assertEqual(findings[1].status, "PASS")

            pw_fail = findings[2]
            self.assertEqual(pw_fail.rule_id, "iam_account_password_policy_min_length_14")
            self.assertIsNone(pw_fail.resource_arn)
            self.assertIsNone(pw_fail.resource_id)

            self.assertEqual(len(errors), 1)
            self.assertEqual(errors[0].kind, "access_denied")
            self.assertEqual(errors[0].service, "access-analyzer")
            self.assertEqual(errors[0].region, "ap-southeast-2")

    def test_run_exit_1_success_crash_timeout_and_version_mismatch(self) -> None:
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
                steampipe.run(ctx, version_fn=lambda: "2.0.0")

            res1_missing = steampipe.run(
                ctx,
                version_fn=lambda: "2.5.1",
                env_override={},
                runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unknown flag"),
            )
            self.assertEqual(res1_missing.exit_code, 1)
            self.assertEqual(len(res1_missing.errors), 1)
            self.assertEqual(res1_missing.errors[0].kind, "crash")

            def _exit_1_with_export(cmd, **kw):
                (raw_dir / "powerpipe.json").write_text("{}", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 1, stdout="alarm", stderr="")

            res1 = steampipe.run(
                ctx,
                version_fn=lambda: "2.5.1",
                env_override={},
                runner=_exit_1_with_export,
            )
            self.assertEqual(res1.exit_code, 1)
            self.assertEqual(res1.errors, ())

            def _exit_2_with_export(cmd, **kw):
                (raw_dir / "powerpipe.json").write_text("{}", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 2, stdout="error", stderr="")

            res2_ok = steampipe.run(
                ctx,
                version_fn=lambda: "2.5.1",
                env_override={},
                runner=_exit_2_with_export,
            )
            self.assertEqual(res2_ok.exit_code, 2)
            self.assertEqual(res2_ok.errors, ())

            res3 = steampipe.run(
                ctx,
                version_fn=lambda: "2.5.1",
                env_override={},
                runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 3, stdout="", stderr="boom"),
            )
            self.assertEqual(res3.exit_code, 3)
            self.assertEqual(len(res3.errors), 1)
            self.assertEqual(res3.errors[0].kind, "crash")

            def _timeout(cmd, **kw):
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=10)

            rest = steampipe.run(
                ctx,
                version_fn=lambda: "2.5.1",
                env_override={},
                runner=_timeout,
                timeout_seconds=10,
            )
            self.assertEqual(len(rest.errors), 1)
            self.assertEqual(rest.errors[0].kind, "timeout")

    def test_capability_steampipe_yaml_validates_against_gt(self) -> None:
        gt = load_ground_truth(check_repo=False)
        cap = load_capability(
            REPO / "benchmark" / "mappings" / "capability" / "steampipe.yaml",
            known_gt_ids=gt.keys(),
            expected_tool="steampipe",
        )
        self.assertEqual(cap.tool_version, steampipe.PINNED_VERSION)
        self.assertEqual(len(cap.checkable_ids()), 37)
        self.assertIn("s3.s3_public", cap.checkable_ids())
        self.assertIn("iam.password_policy_no_symbol_required", cap.checkable_ids())


if __name__ == "__main__":
    unittest.main()
