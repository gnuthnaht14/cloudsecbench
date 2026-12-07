"""Unit tests for the Prowler adapter and capability/prowler.yaml."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from harness.adapters import REGISTRY, prowler
from harness.adapters.base import ScanContext
from harness.config import StepFailedError
from harness.gt import load_capability, load_ground_truth

REPO = Path(__file__).resolve().parent.parent
FIXTURE_OCSF = REPO / "tests" / "fixtures" / "prowler" / "prowler_baseline_sample.ocsf.json"


class TestProwlerAdapter(unittest.TestCase):
    def test_registry_and_no_gt_import_invariant(self) -> None:
        self.assertIn("prowler", REGISTRY)
        self.assertIs(REGISTRY["prowler"], prowler)
        # Adapter source must not import harness.gt or read ground truth / capability files
        src = (REPO / "harness" / "adapters" / "prowler.py").read_text(encoding="utf-8")
        self.assertNotIn("harness.gt", src)
        self.assertNotIn("sadcloud_groundtruth", src)

    def test_normalize_real_fixture_and_access_denied_log(self) -> None:
        raw_records = json.loads(FIXTURE_OCSF.read_text(encoding="utf-8"))
        expected_binary = sum(
            1 for r in raw_records if str(r.get("status_code", "")).upper() in ("FAIL", "PASS")
        )
        expected_dropped = len(raw_records) - expected_binary
        self.assertGreater(expected_dropped, 0)

        with tempfile.TemporaryDirectory() as tmp:
            raw_dir = Path(tmp) / "raw" / "prowler"
            raw_dir.mkdir(parents=True)
            (raw_dir / "prowler.ocsf.json").write_text(
                FIXTURE_OCSF.read_text(encoding="utf-8"), encoding="utf-8"
            )
            (raw_dir / "prowler.log").write_text(
                "2026-11-24 10:17:00,000 [ERROR] s3 -- ClientError[123]: An error occurred (AccessDenied) when calling the GetBucketPolicy operation\n"
                "2026-11-24 10:17:01,000 [INFO] Normal log line\n",
                encoding="utf-8",
            )
            ctx = ScanContext(
                run_id="r20261124-1",
                env="baseline",
                account_id="111111111111",
                region="ap-southeast-2",
                raw_dir=raw_dir,
                aws_profile="cloudsecbench-scan-prowler",
            )
            findings, errors, dropped = prowler.normalize_with_stats(raw_dir, ctx)

            self.assertEqual(len(findings), expected_binary)
            self.assertEqual(dropped, expected_dropped)
            self.assertTrue(all(f.tf_address is None for f in findings))
            self.assertTrue(all(f.tool == "prowler" and f.track == "runtime" for f in findings))
            self.assertTrue(any(f.resource_arn and f.resource_arn.startswith("arn:") for f in findings))
            self.assertEqual(findings[0].raw_ref, "raw/prowler/prowler.ocsf.json#0")

            self.assertEqual(len(errors), 1)
            self.assertEqual(errors[0].kind, "access_denied")
            self.assertEqual(errors[0].service, "s3")
            self.assertEqual(errors[0].raw_ref, "raw/prowler/prowler.log#1")

    def test_run_exit_3_success_crash_timeout_and_version_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_dir = Path(tmp) / "raw"
            ctx = ScanContext(
                run_id="r20261124-1",
                env="A1",
                account_id="111111111111",
                region="ap-southeast-2",
                raw_dir=raw_dir,
            )

            # Version mismatch refuses to start
            with self.assertRaises(StepFailedError):
                prowler.run(ctx, version_fn=lambda: "5.0.0")

            # Exit code 3 is success for Prowler when findings are present
            res3 = prowler.run(
                ctx,
                version_fn=lambda: "5.48.0",
                env_override={},
                runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 3, stdout="ok", stderr=""),
            )
            self.assertEqual(res3.exit_code, 3)
            self.assertEqual(res3.errors, ())

            # Unexpected exit code becomes crash ToolError without raising
            res1 = prowler.run(
                ctx,
                version_fn=lambda: "5.48.0",
                env_override={},
                runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, stdout="", stderr="boom"),
            )
            self.assertEqual(res1.exit_code, 1)
            self.assertEqual(len(res1.errors), 1)
            self.assertEqual(res1.errors[0].kind, "crash")
            self.assertEqual(res1.errors[0].service, "*")

            # Timeout becomes timeout ToolError without raising
            def _timeout(cmd, **kw):
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=10)

            rest = prowler.run(
                ctx,
                version_fn=lambda: "5.48.0",
                env_override={},
                runner=_timeout,
                timeout_seconds=10,
            )
            self.assertEqual(len(rest.errors), 1)
            self.assertEqual(rest.errors[0].kind, "timeout")
            self.assertEqual(rest.errors[0].service, "*")

    def test_capability_prowler_yaml_validates_against_gt(self) -> None:
        gt = load_ground_truth(check_repo=False)
        cap = load_capability(
            REPO / "benchmark" / "mappings" / "capability" / "prowler.yaml",
            known_gt_ids=gt.keys(),
            expected_tool="prowler",
        )
        self.assertEqual(cap.tool_version, prowler.PINNED_VERSION)
        self.assertIn("s3.s3_public", cap.checkable_ids())


if __name__ == "__main__":
    unittest.main()
