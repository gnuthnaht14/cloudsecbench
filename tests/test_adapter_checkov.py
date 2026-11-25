"""Unit tests for the Checkov IaC adapter and capability/checkov.yaml."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from harness.adapters import REGISTRY, checkov
from harness.adapters.base import ScanContext
from harness.config import StepFailedError
from harness.gt import load_capability, load_ground_truth

REPO = Path(__file__).resolve().parent.parent


def _sample_checkov_json() -> dict:
    return {
        "check_type": "terraform_plan",
        "results": {
            "failed_checks": [
                {
                    "check_id": "CKV_AWS_10",
                    "resource": "module.iam.aws_iam_account_password_policy.main[0]",
                    "resource_address": "module.iam.aws_iam_account_password_policy.main[0]",
                },
                {
                    "check_id": "CKV2_AWS_40",
                    "resource": "module.iam.aws_iam_policy.policy[0]",
                    "resource_address": "module.iam.aws_iam_policy.policy[0]",
                },
            ],
            "passed_checks": [
                {
                    "check_id": "CKV_AWS_10",
                    "resource": "aws_iam_account_password_policy.password_policy_twin[0]",
                    "resource_address": "aws_iam_account_password_policy.password_policy_twin[0]",
                }
            ],
            "skipped_checks": [{"check_id": "CKV_AWS_999"}],
        },
    }


class TestCheckovAdapter(unittest.TestCase):
    def test_registry_and_no_gt_import_invariant(self) -> None:
        self.assertIn("checkov", REGISTRY)
        self.assertIs(REGISTRY["checkov"], checkov)
        src = (REPO / "harness" / "adapters" / "checkov.py").read_text(encoding="utf-8")
        self.assertNotIn("harness.gt", src)
        self.assertNotIn("sadcloud_groundtruth", src)

    def test_normalize_checkov_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_dir = Path(tmp) / "raw" / "checkov"
            raw_dir.mkdir(parents=True)
            (raw_dir / "results_json.json").write_text(
                json.dumps(_sample_checkov_json()),
                encoding="utf-8",
            )
            ctx = ScanContext(
                run_id="r20261125-1",
                env="A1",
                account_id="111111111111",
                region="ap-southeast-2",
                raw_dir=raw_dir,
                plan_json=Path(tmp) / "plan.json",
            )
            findings, errors, dropped = checkov.normalize_with_stats(raw_dir, ctx)

            self.assertEqual(dropped, 1)
            self.assertEqual(errors, [])
            self.assertEqual(len(findings), 3)
            self.assertTrue(all(f.tool == "checkov" and f.track == "iac" for f in findings))
            self.assertTrue(all(f.account_id is None and f.region is None for f in findings))
            self.assertEqual(findings[0].status, "FAIL")
            self.assertEqual(
                findings[0].tf_address,
                "module.iam.aws_iam_account_password_policy.main[0]",
            )
            self.assertEqual(findings[2].status, "PASS")
            self.assertEqual(
                findings[2].tf_address,
                "aws_iam_account_password_policy.password_policy_twin[0]",
            )

    def test_run_exit_1_success_crash_timeout_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_dir = Path(tmp) / "raw"
            plan = Path(tmp) / "plan.json"
            plan.write_text("{}", encoding="utf-8")

            ctx_no_plan = ScanContext(
                run_id="r20261125-1",
                env="A1",
                account_id="111111111111",
                region="ap-southeast-2",
                raw_dir=raw_dir,
            )
            with self.assertRaises(StepFailedError):
                checkov.run(ctx_no_plan, version_fn=lambda: "3.4.11")

            ctx = ScanContext(
                run_id="r20261125-1",
                env="A1",
                account_id="111111111111",
                region="ap-southeast-2",
                raw_dir=raw_dir,
                plan_json=plan,
            )
            with self.assertRaises(StepFailedError):
                checkov.run(ctx, version_fn=lambda: "3.0.0")

            res1 = checkov.run(
                ctx,
                version_fn=lambda: "3.4.11",
                env_override={},
                runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, stdout="ok", stderr=""),
            )
            self.assertEqual(res1.exit_code, 1)
            self.assertEqual(res1.errors, ())

            res2 = checkov.run(
                ctx,
                version_fn=lambda: "3.4.11",
                env_override={},
                runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 2, stdout="", stderr="boom"),
            )
            self.assertEqual(len(res2.errors), 1)
            self.assertEqual(res2.errors[0].kind, "crash")

            def _timeout(cmd, **kw):
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=10)

            rest = checkov.run(
                ctx,
                version_fn=lambda: "3.4.11",
                env_override={},
                runner=_timeout,
                timeout_seconds=10,
            )
            self.assertEqual(len(rest.errors), 1)
            self.assertEqual(rest.errors[0].kind, "timeout")

    def test_capability_checkov_yaml_validates_against_gt(self) -> None:
        gt = load_ground_truth(check_repo=False)
        cap = load_capability(
            REPO / "benchmark" / "mappings" / "capability" / "checkov.yaml",
            known_gt_ids=gt.keys(),
            expected_tool="checkov",
        )
        self.assertEqual(cap.tool_version, checkov.PINNED_VERSION)
        self.assertEqual(cap.track, "iac")
        self.assertIn("iam.admin_iam_policy", cap.checkable_ids())
        self.assertIn("s3.s3_public", cap.checkable_ids())


if __name__ == "__main__":
    unittest.main()
