"""Unit tests for the ScoutSuite adapter and capability/scoutsuite.yaml."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from harness.adapters import REGISTRY, scoutsuite
from harness.adapters.base import ScanContext
from harness.config import StepFailedError
from harness.gt import load_capability, load_ground_truth

REPO = Path(__file__).resolve().parent.parent


def _sample_results() -> dict:
    return {
        "account_id": "111111111111",
        "services": {
            "iam": {
                "roles": {
                    "AROA1234567890EXAMPLE": {
                        "arn": "arn:aws:iam::111111111111:role/sadcloud-open-role",
                        "id": "AROA1234567890EXAMPLE",
                        "name": "sadcloud-open-role",
                    }
                },
                "findings": {
                    "iam-assume-role-policy-allows-all": {
                        "items": [
                            "iam.roles.AROA1234567890EXAMPLE.assume_role_policy.PolicyDocument.Statement.0"
                        ]
                    },
                    "iam-password-policy-minimum-length": {
                        "items": ["iam.password_policy.MinimumPasswordLength"]
                    },
                },
            },
            "ec2": {
                "regions": {
                    "ap-southeast-2": {
                        "vpcs": {
                            "vpc-11111111": {
                                "id": "vpc-11111111",
                                "security_groups": {
                                    "sg-22222222": {
                                        "arn": "arn:aws:ec2:ap-southeast-2:111111111111:security-group/sg-22222222",
                                        "id": "sg-22222222",
                                        "name": "sadcloud-ssh-all",
                                    }
                                },
                            }
                        },
                        "findings": {},
                    }
                },
                "findings": {
                    "ec2-security-group-opens-SSH-port-to-all": {
                        "items": [
                            "ec2.regions.ap-southeast-2.vpcs.vpc-11111111.security_groups.sg-22222222.rules.ingress.protocols.TCP.ports.22.cidrs.0.CIDR"
                        ]
                    },
                    "ec2-security-group-opens-all-ports-to-self": {
                        "items": [
                            "ec2.regions.ap-southeast-2.vpcs.vpc-11111111.security_groups.sg-22222222.rules.ingress.protocols.ALL.ports.ALL.security_groups.sg-99999999"
                        ]
                    },
                    "ec2-ebs-default-encryption-disabled": {
                        "items": [
                            "ec2.regions.ap-southeast-2.regional_settings.0.NoDefaultEBSEncryption"
                        ]
                    },
                },
            },
            "s3": {
                "buckets": {
                    "sadcloud-public-bkt-id": {
                        "arn": "arn:aws:s3:::sadcloud-public-bkt",
                        "id": "sadcloud-public-bkt-id",
                        "name": "sadcloud-public-bkt",
                    }
                },
                "findings": {
                    "s3-bucket-world-policy-star": {
                        "items": ["s3.buckets.sadcloud-public-bkt-id.policy.Statement.0"]
                    }
                },
            },
            "config": {
                "findings": {
                    "config-recorder-not-configured": {
                        "items": ["config.regions.ap-southeast-2.NotConfigured"]
                    }
                }
            },
        },
    }


class TestScoutSuiteAdapter(unittest.TestCase):
    def test_registry_and_no_gt_import_invariant(self) -> None:
        self.assertIn("scoutsuite", REGISTRY)
        self.assertIs(REGISTRY["scoutsuite"], scoutsuite)
        src = (REPO / "harness" / "adapters" / "scoutsuite.py").read_text(encoding="utf-8")
        self.assertNotIn("harness.gt", src)
        self.assertNotIn("sadcloud_groundtruth", src)

    def test_normalize_js_and_errors_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_dir = Path(tmp) / "raw" / "scoutsuite"
            res_dir = raw_dir / "scoutsuite-results"
            res_dir.mkdir(parents=True)
            (res_dir / "scoutsuite_results_aws-111111111111.js").write_text(
                "scoutsuite_results =\n" + json.dumps(_sample_results()),
                encoding="utf-8",
            )
            (res_dir / "scoutsuite_errors_aws-111111111111.json").write_text(
                json.dumps(
                    [
                        {
                            "file": "directconnect.py",
                            "line": 11,
                            "exception": "Failed to describe Direct Connect connections: An error occurred (AccessDeniedException) when calling DescribeConnections",
                        },
                        {
                            "file": "utils.py",
                            "line": 55,
                            "exception": "Failed to get all pages from paginator for the redshift service: An error occurred (AccessDenied)",
                        },
                    ]
                ),
                encoding="utf-8",
            )

            ctx = ScanContext(
                run_id="r20261125-1",
                env="A1",
                account_id="111111111111",
                region="ap-southeast-2",
                raw_dir=raw_dir,
                aws_profile="cloudsecbench-scan-scoutsuite",
            )
            findings, errors, dropped = scoutsuite.normalize_with_stats(raw_dir, ctx)

            self.assertEqual(dropped, 0)
            self.assertEqual(len(findings), 7)
            self.assertTrue(all(f.tool == "scoutsuite" and f.track == "runtime" for f in findings))
            self.assertTrue(all(f.status == "FAIL" and f.tf_address is None for f in findings))

            by_rule = {f.rule_id: f for f in findings}
            self.assertEqual(
                by_rule["iam-assume-role-policy-allows-all"].resource_arn,
                "arn:aws:iam::111111111111:role/sadcloud-open-role",
            )
            self.assertEqual(by_rule["iam-assume-role-policy-allows-all"].region, "global")

            self.assertEqual(by_rule["ec2-security-group-opens-SSH-port-to-all"].resource_id, "sg-22222222")
            self.assertEqual(by_rule["ec2-security-group-opens-all-ports-to-self"].resource_id, "sg-22222222")
            self.assertEqual(by_rule["ec2-security-group-opens-SSH-port-to-all"].region, "ap-southeast-2")

            self.assertEqual(by_rule["s3-bucket-world-policy-star"].resource_arn, "arn:aws:s3:::sadcloud-public-bkt")
            self.assertEqual(by_rule["s3-bucket-world-policy-star"].resource_id, "sadcloud-public-bkt")
            self.assertEqual(by_rule["s3-bucket-world-policy-star"].region, "global")

            self.assertIsNone(by_rule["config-recorder-not-configured"].resource_arn)
            self.assertIsNone(by_rule["config-recorder-not-configured"].resource_id)
            self.assertEqual(by_rule["config-recorder-not-configured"].region, "ap-southeast-2")
            self.assertIsNone(by_rule["ec2-ebs-default-encryption-disabled"].resource_id)

            self.assertEqual(len(errors), 2)
            self.assertEqual(errors[0].kind, "access_denied")
            self.assertEqual(errors[0].service, "directconnect")
            self.assertEqual(errors[1].kind, "access_denied")
            self.assertEqual(errors[1].service, "redshift")
            self.assertEqual(
                errors[0].raw_ref,
                "raw/scoutsuite/scoutsuite-results/scoutsuite_errors_aws-111111111111.json#0",
            )

    def test_run_exit_200_success_crash_timeout_and_version_mismatch(self) -> None:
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
                scoutsuite.run(ctx, version_fn=lambda: "5.0.0")

            res200 = scoutsuite.run(
                ctx,
                version_fn=lambda: "5.14.0",
                env_override={},
                runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 200, stdout="ok", stderr=""),
            )
            self.assertEqual(res200.exit_code, 200)
            self.assertEqual(res200.errors, ())

            res1 = scoutsuite.run(
                ctx,
                version_fn=lambda: "5.14.0",
                env_override={},
                runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, stdout="", stderr="boom"),
            )
            self.assertEqual(res1.exit_code, 1)
            self.assertEqual(len(res1.errors), 1)
            self.assertEqual(res1.errors[0].kind, "crash")

            def _timeout(cmd, **kw):
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=10)

            rest = scoutsuite.run(
                ctx,
                version_fn=lambda: "5.14.0",
                env_override={},
                runner=_timeout,
                timeout_seconds=10,
            )
            self.assertEqual(len(rest.errors), 1)
            self.assertEqual(rest.errors[0].kind, "timeout")

    def test_capability_scoutsuite_yaml_validates_against_gt(self) -> None:
        gt = load_ground_truth(check_repo=False)
        cap = load_capability(
            REPO / "benchmark" / "mappings" / "capability" / "scoutsuite.yaml",
            known_gt_ids=gt.keys(),
            expected_tool="scoutsuite",
        )
        self.assertEqual(cap.tool_version, scoutsuite.PINNED_VERSION)
        self.assertEqual(len(cap.checkable_ids()), 36)
        self.assertIn("s3.s3_public", cap.checkable_ids())
        self.assertIn("glacier.glacier_public", cap.checkable_ids())


if __name__ == "__main__":
    unittest.main()
