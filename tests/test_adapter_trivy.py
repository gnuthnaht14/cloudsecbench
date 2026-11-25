"""Unit tests for the Trivy IaC adapter and capability/trivy.yaml."""
from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from harness.adapters import REGISTRY, trivy
from harness.adapters.base import ScanContext
from harness.config import StepFailedError
from harness.gt import load_capability, load_ground_truth

REPO = Path(__file__).resolve().parent.parent


def _sample_plan_json() -> dict:
    return {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_s3_bucket.s3_public_twin[0]",
                        "mode": "managed",
                        "type": "aws_s3_bucket",
                        "name": "s3_public_twin",
                    }
                ],
                "child_modules": [
                    {
                        "address": "module.cloudtrail",
                        "resources": [
                            {
                                "address": "module.cloudtrail.aws_cloudtrail.main[0]",
                                "mode": "managed",
                                "type": "aws_cloudtrail",
                                "name": "main",
                            },
                            {
                                "address": "module.cloudtrail.data.aws_iam_policy_document.doc[0]",
                                "mode": "data",
                                "type": "aws_iam_policy_document",
                                "name": "doc",
                                "values": {"statement": [{"resources": [None]}]},
                            },
                        ],
                    }
                ],
            }
        }
    }


def _sample_trivy_json() -> dict:
    mod_hash = hashlib.md5(b"module.cloudtrail").hexdigest()
    return {
        "Results": [
            {
                "Target": ".",
                "Misconfigurations": [
                    {
                        "ID": "AWS-0057",
                        "Status": "PASS",
                        "CauseMetadata": {},
                    }
                ],
            },
            {
                "Target": "main.tf",
                "Misconfigurations": [
                    {
                        "ID": "AWS-0016",
                        "Status": "FAIL",
                        "CauseMetadata": {"Resource": f"aws_cloudtrail.main_{mod_hash}"},
                    },
                    {
                        "ID": "AWS-0089",
                        "Status": "PASS",
                        "CauseMetadata": {"Resource": "aws_s3_bucket.s3_public_twin"},
                    },
                ],
            },
        ]
    }


class TestTrivyAdapter(unittest.TestCase):
    def test_registry_and_no_gt_import_invariant(self) -> None:
        self.assertIn("trivy", REGISTRY)
        self.assertIs(REGISTRY["trivy"], trivy)
        src = (REPO / "harness" / "adapters" / "trivy.py").read_text(encoding="utf-8")
        self.assertNotIn("harness.gt", src)
        self.assertNotIn("sadcloud_groundtruth", src)

    def test_normalize_reconstructs_module_and_twin_addresses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            plan_path = tdir / "plan.json"
            plan_path.write_text(json.dumps(_sample_plan_json()), encoding="utf-8")
            raw_dir = tdir / "raw" / "trivy"
            raw_dir.mkdir(parents=True)
            (raw_dir / "trivy.json").write_text(
                json.dumps(_sample_trivy_json()),
                encoding="utf-8",
            )
            ctx = ScanContext(
                run_id="r20261125-1",
                env="A1",
                account_id="111111111111",
                region="ap-southeast-2",
                raw_dir=raw_dir,
                plan_json=plan_path,
            )
            findings, errors, dropped = trivy.normalize_with_stats(raw_dir, ctx)

            self.assertEqual(dropped, 1)
            self.assertEqual(errors, [])
            self.assertEqual(len(findings), 2)
            self.assertTrue(all(f.tool == "trivy" and f.track == "iac" for f in findings))
            self.assertTrue(all(f.account_id is None and f.region is None for f in findings))
            self.assertEqual(findings[0].rule_id, "AWS-0016")
            self.assertEqual(findings[0].status, "FAIL")
            self.assertEqual(findings[0].tf_address, "module.cloudtrail.aws_cloudtrail.main[0]")
            self.assertEqual(findings[1].status, "PASS")
            self.assertEqual(findings[1].tf_address, "aws_s3_bucket.s3_public_twin[0]")

    def test_run_scrubs_nulls_and_handles_crash_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            raw_dir = tdir / "raw"
            plan = tdir / "plan.json"
            plan.write_text(json.dumps(_sample_plan_json()), encoding="utf-8")

            ctx_no_plan = ScanContext(
                run_id="r20261125-1",
                env="A1",
                account_id="111111111111",
                region="ap-southeast-2",
                raw_dir=raw_dir,
            )
            with self.assertRaises(StepFailedError):
                trivy.run(ctx_no_plan, version_fn=lambda: "0.76.2")

            ctx = ScanContext(
                run_id="r20261125-1",
                env="A1",
                account_id="111111111111",
                region="ap-southeast-2",
                raw_dir=raw_dir,
                plan_json=plan,
            )
            with self.assertRaises(StepFailedError):
                trivy.run(ctx, version_fn=lambda: "0.50.0")

            res0 = trivy.run(
                ctx,
                version_fn=lambda: "0.76.2",
                env_override={},
                runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr=""),
            )
            self.assertEqual(res0.exit_code, 0)
            self.assertEqual(res0.errors, ())
            scrubbed = json.loads((raw_dir / "plan_scrubbed.json").read_text(encoding="utf-8"))
            doc_vals = scrubbed["planned_values"]["root_module"]["child_modules"][0]["resources"][1]["values"]
            self.assertEqual(doc_vals["statement"][0]["resources"], [])

            res1 = trivy.run(
                ctx,
                version_fn=lambda: "0.76.2",
                env_override={},
                runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, stdout="", stderr="boom"),
            )
            self.assertEqual(len(res1.errors), 1)
            self.assertEqual(res1.errors[0].kind, "crash")

            def _timeout(cmd, **kw):
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=10)

            rest = trivy.run(
                ctx,
                version_fn=lambda: "0.76.2",
                env_override={},
                runner=_timeout,
                timeout_seconds=10,
            )
            self.assertEqual(len(rest.errors), 1)
            self.assertEqual(rest.errors[0].kind, "timeout")

    def test_capability_trivy_yaml_validates_against_gt(self) -> None:
        gt = load_ground_truth(check_repo=False)
        cap = load_capability(
            REPO / "benchmark" / "mappings" / "capability" / "trivy.yaml",
            known_gt_ids=gt.keys(),
            expected_tool="trivy",
        )
        self.assertEqual(cap.tool_version, trivy.PINNED_VERSION)
        self.assertEqual(cap.track, "iac")
        self.assertIn("cloudtrail.no_log_file_validation", cap.checkable_ids())
        self.assertIn("s3.s3_public", cap.checkable_ids())


if __name__ == "__main__":
    unittest.main()
