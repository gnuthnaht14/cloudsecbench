"""Unit tests for `harness/scoring.py`."""
from __future__ import annotations

import csv
import json
import tempfile
import unittest
from pathlib import Path

from benchmark.verify import VerifyEntryResult, VerifyReport
from harness.adapters.base import FINDING_SCHEMA, TOOL_ERROR_SCHEMA, Finding, ToolError
from harness.config import ContractError
from harness.gt import CapabilityMatrix, parse_ground_truth_doc
from harness.resource_index import IndexEntry, ResourceIndex, ResourceRecord
from harness.scoring import AdjudicationRow, ToolRunInputs, score_run, write_score_outputs

RUN_ID = "r20261124-1"
ACCOUNT_ID = "111111111111"
REGION = "ap-southeast-2"
TS = "2026-11-24T09:00:00Z"


def _gt_entries():
    return parse_ground_truth_doc(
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
                    "deploy_status": "verified",
                    "reproducible": "yes",
                    "corpus": "mvp",
                    "env_a_variant": "A1",
                    "resource": {"type": "AWS::S3::Bucket", "tf_address": "module.s3.aws_s3_bucket.public[0]"},
                    "verify": "s3.bucket_policy_is_public",
                    "twin": "aws_s3_bucket.s3_public_twin[0]",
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
                    "deploy_status": "verified",
                    "reproducible": "yes",
                    "corpus": "mvp",
                    "env_a_variant": "A1",
                    "resource": {"type": "AWS::KMS::Key", "tf_address": "module.kms.aws_kms_key.main[0]"},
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
                    "deploy_status": "verified",
                    "reproducible": "yes",
                    "corpus": "mvp",
                    "env_a_variant": "A1",
                    "resource": {"type": "AWS::SNS::Topic", "tf_address": "module.sns.aws_sns_topic.main[0]"},
                    "verify": "sns.topic_policy_is_world_accessible",
                    "twin": "aws_sns_topic.topic_world_policy_twin[0]",
                },
                {
                    "id": "iam.password_policy_minimum_length",
                    "module": "modules/aws/iam",
                    "variable": "password_policy_minimum_length",
                    "scope": "account",
                    "category": "identity_auth",
                    "basis": "cis",
                    "prowler": ["iam_password_policy_minimum_length_14"],
                    "prowler_mapping": "sheet",
                    "deploy_status": "verified",
                    "reproducible": "yes",
                    "corpus": "target",
                    "env_a_variant": "A1",
                    "resource": {"type": "AWS::IAM::AccountPasswordPolicy", "tf_address": None},
                    "verify": "iam.password_min_length_below_14",
                    "twin": "aws_iam_account_password_policy.twin[0]",
                },
                {
                    "id": "s3.website_enabled",
                    "module": "modules/aws/s3",
                    "variable": "website_enabled",
                    "scope": "resource",
                    "category": "public_access",
                    "basis": "opinion",
                    "prowler": [],
                    "prowler_mapping": "no_check",
                    "deploy_status": "verified",
                    "reproducible": "yes",
                    "corpus": "target",
                    "env_a_variant": "A1",
                    "resource": {"type": "AWS::S3::Bucket", "tf_address": "module.s3.aws_s3_bucket.main[0]"},
                    "verify": "s3.website_is_enabled",
                    "twin": "aws_s3_bucket.website_enabled_twin[0]",
                },
            ],
        }
    )


def _cap(tool: str = "prowler", track: str = "runtime") -> CapabilityMatrix:
    return CapabilityMatrix(
        schema_version=1,
        tool=tool,
        tool_version="5.48.0",
        track=track,
        built_from="test",
        rules={
            "rule_s3_public": ("s3.s3_public",),
            "rule_kms_rot": ("kms.key_rotation_disabled",),
            "rule_sns_world": ("sns.topic_world_policy",),
            "rule_iam_pw14": ("iam.password_policy_minimum_length",),
        },
    )


def _finding(
    env: str,
    rule_id: str,
    *,
    tool: str = "prowler",
    track: str = "runtime",
    status: str = "FAIL",
    account_id: str | None = ACCOUNT_ID,
    region: str | None = REGION,
    arn: str | None = None,
    rid: str | None = None,
    tf_address: str | None = None,
    raw_ref: str = "raw#1",
) -> Finding:
    return Finding(
        schema=FINDING_SCHEMA,
        run_id=RUN_ID,
        env=env,
        tool=tool,
        track=track,
        rule_id=rule_id,
        status=status,
        account_id=account_id,
        region=region,
        resource_arn=arn,
        resource_id=rid,
        tf_address=tf_address,
        raw_ref=raw_ref,
    )


def _make_indices(ids: list[str]) -> dict[str, ResourceIndex]:
    a_entries: dict[str, IndexEntry] = {}
    b_entries: dict[str, IndexEntry] = {}
    for gid in ids:
        if gid == "s3.s3_public":
            a_entries[gid] = IndexEntry(
                "resource",
                (ResourceRecord("module.s3.aws_s3_bucket.public[0]", "aws_s3_bucket", "arn:aws:s3:::a-pub", ("a-pub",)),),
            )
            b_entries[gid] = IndexEntry(
                "resource",
                (ResourceRecord("aws_s3_bucket.s3_public_twin[0]", "aws_s3_bucket", "arn:aws:s3:::b-pub", ("b-pub",)),),
            )
        elif gid == "kms.key_rotation_disabled":
            a_entries[gid] = IndexEntry(
                "resource",
                (ResourceRecord("module.kms.aws_kms_key.main[0]", "aws_kms_key", "arn:aws:kms:ap-southeast-2:111111111111:key/k-a", ("k-a",)),),
            )
            b_entries[gid] = IndexEntry(
                "resource",
                (ResourceRecord("aws_kms_key.key_rotation_disabled_twin[0]", "aws_kms_key", "arn:aws:kms:ap-southeast-2:111111111111:key/k-b", ("k-b",)),),
            )
        elif gid == "sns.topic_world_policy":
            a_entries[gid] = IndexEntry(
                "resource",
                (ResourceRecord("module.sns.aws_sns_topic.main[0]", "aws_sns_topic", "arn:aws:sns:ap-southeast-2:111111111111:t-a", ("t-a",)),),
            )
            b_entries[gid] = IndexEntry(
                "resource",
                (ResourceRecord("aws_sns_topic.topic_world_policy_twin[0]", "aws_sns_topic", "arn:aws:sns:ap-southeast-2:111111111111:t-b", ("t-b",)),),
            )
        elif gid == "iam.password_policy_minimum_length":
            a_entries[gid] = IndexEntry("account", ())
            b_entries[gid] = IndexEntry("account", ())
        elif gid == "s3.website_enabled":
            a_entries[gid] = IndexEntry(
                "resource",
                (ResourceRecord("module.s3.aws_s3_bucket.main[0]", "aws_s3_bucket", "arn:aws:s3:::a-web", ("a-web",)),),
            )
            b_entries[gid] = IndexEntry(
                "resource",
                (ResourceRecord("aws_s3_bucket.website_enabled_twin[0]", "aws_s3_bucket", "arn:aws:s3:::b-web", ("b-web",)),),
            )
    return {
        "A1": ResourceIndex("cloudsecbench.resource_index/1", RUN_ID, "A1", ACCOUNT_ID, REGION, TS, a_entries),
        "B": ResourceIndex("cloudsecbench.resource_index/1", RUN_ID, "B", ACCOUNT_ID, REGION, TS, b_entries),
    }


def _make_verify(ids: list[str], overrides_a=None, overrides_b=None) -> dict[str, VerifyReport]:
    oa = overrides_a or {}
    ob = overrides_b or {}
    res_a = {
        gid: oa.get(gid, VerifyEntryResult("s3.bucket_policy_is_public", True, None))
        for gid in ids
    }
    res_b = {
        gid: ob.get(gid, VerifyEntryResult("s3.bucket_policy_is_public", False, None))
        for gid in ids
    }
    return {
        "A1": VerifyReport("cloudsecbench.verify/1", RUN_ID, "A1", TS, res_a),
        "B": VerifyReport("cloudsecbench.verify/1", RUN_ID, "B", TS, res_b),
    }


class TestScoring(unittest.TestCase):
    def setUp(self) -> None:
        self.gt = _gt_entries()

    def test_score1_baseline_and_account_scope(self) -> None:
        ids = ["s3.s3_public", "kms.key_rotation_disabled", "iam.password_policy_minimum_length"]
        baseline = [
            # Account-scope check failing in baseline MUST NOT subtract A1 TP
            _finding("baseline", "rule_iam_pw14", region="global", rid="111111111111", raw_ref="base#1"),
            # Resource-scope FAIL on SAME resource removes A1 finding
            _finding("baseline", "rule_s3_public", arn="arn:aws:s3:::a-pub", raw_ref="base#2"),
            # Resource-scope FAIL on ANOTHER resource does NOT remove A1 finding
            _finding("baseline", "rule_kms_rot", arn="arn:aws:kms:ap-southeast-2:111111111111:key/other", raw_ref="base#3"),
        ]
        a1 = [
            _finding("A1", "rule_iam_pw14", region="global", rid="111111111111", raw_ref="a1#1"),
            _finding("A1", "rule_s3_public", arn="arn:aws:s3:::a-pub", raw_ref="a1#2"),
            _finding("A1", "rule_kms_rot", arn="arn:aws:kms:ap-southeast-2:111111111111:key/k-a", raw_ref="a1#3"),
        ]
        b = [
            # Account-scope FAIL in B is FP
            _finding("B", "rule_iam_pw14", region="global", rid="111111111111", raw_ref="b#1"),
        ]
        res = score_run(
            run_id=RUN_ID,
            account_id=ACCOUNT_ID,
            region=REGION,
            gt_entries=self.gt,
            resource_indices=_make_indices(ids),
            verify_reports=_make_verify(ids),
            tool_inputs=[ToolRunInputs("prowler", "runtime", _cap(), {"A1": a1, "B": b}, {}, baseline)],
        )
        by_id = {r.gt_id: r for r in res.outcomes}
        self.assertEqual(by_id["iam.password_policy_minimum_length"].outcome_a, "TP")
        self.assertEqual(by_id["iam.password_policy_minimum_length"].outcome_b, "FP")
        self.assertEqual(by_id["s3.s3_public"].outcome_a, "FN")
        self.assertEqual(by_id["kms.key_rotation_disabled"].outcome_a, "TP")

    def test_score1_missing_baseline_skips_s7_with_warning(self) -> None:
        ids = ["s3.s3_public"]
        res = score_run(
            run_id=RUN_ID,
            account_id=ACCOUNT_ID,
            region=REGION,
            gt_entries=self.gt,
            resource_indices=_make_indices(ids),
            verify_reports=_make_verify(ids),
            tool_inputs=[
                ToolRunInputs(
                    "prowler",
                    "runtime",
                    _cap(),
                    {"A1": [_finding("A1", "rule_s3_public", arn="arn:aws:s3:::a-pub")], "B": []},
                    {},
                    baseline_findings=None,
                )
            ],
        )
        self.assertEqual(len(res.warnings), 1)
        self.assertIn("skipped S7", res.warnings[0])

    def test_score2_matching_dedup_extra_iac_and_s3_exclusions(self) -> None:
        ids = ["s3.s3_public", "kms.key_rotation_disabled", "sns.topic_world_policy"]
        a1 = [
            # Right ARN, unmapped rule -> extra_findings.csv (no match)
            _finding("A1", "unmapped_s3_rule", arn="arn:aws:s3:::a-pub", raw_ref="a1#extra"),
            # Mapped rule on another resource -> ignored (not in index)
            _finding("A1", "rule_s3_public", arn="arn:aws:s3:::foreign", raw_ref="a1#foreign"),
            # Match through `ids` (arn=None), duplicated twice -> 1 TP with 2 evidence refs
            _finding("A1", "rule_s3_public", rid="a-pub", raw_ref="a1#dup1"),
            _finding("A1", "rule_s3_public", rid="a-pub", raw_ref="a1#dup2"),
            # Wrong region and PASS status -> dropped in S5
            _finding("A1", "rule_kms_rot", region="us-east-1", arn="arn:aws:kms:ap-southeast-2:111111111111:key/k-a", raw_ref="a1#badreg"),
            _finding("A1", "rule_kms_rot", status="PASS", arn="arn:aws:kms:ap-southeast-2:111111111111:key/k-a", raw_ref="a1#pass"),
        ]
        # Verify: sns excluded because verify_a=False
        ver = _make_verify(ids, overrides_a={"sns.topic_world_policy": VerifyEntryResult("sns.topic_policy_is_world_accessible", False, None)})
        res = score_run(
            run_id=RUN_ID,
            account_id=ACCOUNT_ID,
            region=REGION,
            gt_entries=self.gt,
            resource_indices=_make_indices(ids),
            verify_reports=ver,
            tool_inputs=[ToolRunInputs("prowler", "runtime", _cap(), {"A1": a1, "B": []}, {}, [])],
        )
        by_id = {r.gt_id: r for r in res.outcomes}
        self.assertEqual(by_id["s3.s3_public"].outcome_a, "TP")
        self.assertEqual(by_id["s3.s3_public"].evidence_a, "a1#dup1;a1#dup2")
        self.assertFalse(by_id["sns.topic_world_policy"].in_gt)
        self.assertEqual(by_id["sns.topic_world_policy"].excluded_reason, "verify_a_false")
        self.assertEqual(by_id["kms.key_rotation_disabled"].outcome_a, "FN")

        self.assertEqual(len(res.extra_findings), 1)
        self.assertEqual(res.extra_findings[0].rule_id, "unmapped_s3_rule")

        m = res.metrics["tracks"]["runtime"]["prowler"]
        self.assertEqual(m["gt"], 2)
        self.assertEqual(m["tp"], 1)
        self.assertAlmostEqual(m["tpr"], m["coverage"] * m["recall_app"])

        with tempfile.TemporaryDirectory() as tmp:
            write_score_outputs(Path(tmp), res)
            with (Path(tmp) / "outcomes.csv").open(encoding="utf-8") as fh:
                outcomes_rows = list(csv.DictReader(fh))
            self.assertEqual(len(outcomes_rows), 3)
            metrics_loaded = json.loads((Path(tmp) / "metrics.json").read_text(encoding="utf-8"))
            self.assertEqual(metrics_loaded["run_id"], RUN_ID)

    def test_score2_iac_tf_address_and_absence_na(self) -> None:
        ids = ["s3.s3_public", "iam.password_policy_minimum_length"]
        a1 = [
            _finding(
                "A1",
                "rule_s3_public",
                track="iac",
                tool="checkov",
                account_id=None,
                region=None,
                tf_address="module.s3.aws_s3_bucket.public[0]",
                raw_ref="iac#1",
            )
        ]
        res = score_run(
            run_id=RUN_ID,
            account_id=ACCOUNT_ID,
            region=REGION,
            gt_entries=self.gt,
            resource_indices=_make_indices(ids),
            verify_reports=_make_verify(ids),
            tool_inputs=[ToolRunInputs("checkov", "iac", _cap("checkov", "iac"), {"A1": a1, "B": []}, {})],
        )
        by_id = {r.gt_id: r for r in res.outcomes}
        self.assertEqual(by_id["s3.s3_public"].outcome_a, "TP")
        self.assertTrue(by_id["iam.password_policy_minimum_length"].na)
        self.assertEqual(res.metrics["tracks"]["iac"]["checkov"]["gt"], 1)

    def test_score2_unadjudicated_verify_error_raises_exit_2(self) -> None:
        ids = ["s3.s3_public"]
        ver = _make_verify(ids, overrides_a={"s3.s3_public": VerifyEntryResult("s3.bucket_policy_is_public", None, "boom")})
        with self.assertRaises(ContractError) as ctx:
            score_run(
                run_id=RUN_ID,
                account_id=ACCOUNT_ID,
                region=REGION,
                gt_entries=self.gt,
                resource_indices=_make_indices(ids),
                verify_reports=ver,
                tool_inputs=[ToolRunInputs("prowler", "runtime", _cap(), {"A1": [], "B": []}, {}, [])],
            )
        self.assertEqual(ctx.exception.exit_code, 2)

    def test_score3_fp_tn_and_checkable_denominator(self) -> None:
        ids = ["s3.s3_public", "kms.key_rotation_disabled", "s3.website_enabled"]
        b = [
            # Own rule on twin -> FP
            _finding("B", "rule_s3_public", arn="arn:aws:s3:::b-pub", raw_ref="b#fp"),
            # Unrelated rule on twin -> ignored (TN)
            _finding("B", "rule_kms_rot", arn="arn:aws:s3:::b-pub", raw_ref="b#unrelated"),
        ]
        res = score_run(
            run_id=RUN_ID,
            account_id=ACCOUNT_ID,
            region=REGION,
            gt_entries=self.gt,
            resource_indices=_make_indices(ids),
            verify_reports=_make_verify(ids),
            tool_inputs=[ToolRunInputs("prowler", "runtime", _cap(), {"A1": [], "B": b}, {}, [])],
        )
        by_id = {r.gt_id: r for r in res.outcomes}
        self.assertEqual(by_id["s3.s3_public"].outcome_b, "FP")
        self.assertEqual(by_id["kms.key_rotation_disabled"].outcome_b, "TN")
        self.assertEqual(by_id["s3.website_enabled"].outcome_b, "")  # non-checkable excluded from FPR
        m = res.metrics["tracks"]["runtime"]["prowler"]
        self.assertEqual(m["fp"], 1)
        self.assertEqual(m["tn"], 1)
        self.assertAlmostEqual(m["fpr"], 0.5)

    def test_score4_miss_labels_precedence_star_and_benchmark_failed(self) -> None:
        ids = ["s3.s3_public", "kms.key_rotation_disabled", "sns.topic_world_policy", "s3.website_enabled"]
        # s3.website_enabled is uncheckable AND has an S3 error -> must be `no_rule` (precedence)
        # kms.key_rotation_disabled is checkable AND has kms error -> `tool_error`
        # sns.topic_world_policy has no error -> `rule_missed`
        # s3.s3_public is adjudicated `exclude_entry` -> benchmark_failed, NOT FN
        errors = {
            "A1": [
                ToolError(TOOL_ERROR_SCHEMA, RUN_ID, "A1", "prowler", "access_denied", "s3", REGION, "denied", "raw#e1"),
                ToolError(TOOL_ERROR_SCHEMA, RUN_ID, "A1", "prowler", "throttled", "kms", REGION, "throttled", "raw#e2"),
            ]
        }
        adjs = [
            AdjudicationRow(RUN_ID, "", "", "s3.s3_public", "", "benchmark_failed", "exclude_entry", "broken", "2026-11-24")
        ]
        res = score_run(
            run_id=RUN_ID,
            account_id=ACCOUNT_ID,
            region=REGION,
            gt_entries=self.gt,
            resource_indices=_make_indices(ids),
            verify_reports=_make_verify(ids),
            tool_inputs=[ToolRunInputs("prowler", "runtime", _cap(), {"A1": [], "B": []}, errors, [])],
            adjudications=adjs,
        )
        by_id = {r.gt_id: r for r in res.outcomes}
        self.assertEqual(by_id["s3.s3_public"].miss_label, "")
        self.assertEqual(by_id["s3.s3_public"].outcome_a, "")
        self.assertEqual(by_id["s3.website_enabled"].miss_label, "no_rule")
        self.assertEqual(by_id["kms.key_rotation_disabled"].miss_label, "tool_error")
        self.assertEqual(by_id["sns.topic_world_policy"].miss_label, "rule_missed")
        m = res.metrics["tracks"]["runtime"]["prowler"]
        self.assertEqual(sum(m["miss_labels"].values()), m["fn"])

        # Whole-tool '*' service error turns rule_missed into tool_error
        star_errors = {
            "A1": [ToolError(TOOL_ERROR_SCHEMA, RUN_ID, "A1", "prowler", "crash", "*", REGION, "boom", "raw#star")]
        }
        res_star = score_run(
            run_id=RUN_ID,
            account_id=ACCOUNT_ID,
            region=REGION,
            gt_entries=self.gt,
            resource_indices=_make_indices(ids),
            verify_reports=_make_verify(ids),
            tool_inputs=[ToolRunInputs("prowler", "runtime", _cap(), {"A1": [], "B": []}, star_errors, [])],
            adjudications=adjs,
        )
        by_id_star = {r.gt_id: r for r in res_star.outcomes}
        self.assertEqual(by_id_star["sns.topic_world_policy"].miss_label, "tool_error")
        self.assertEqual(by_id_star["s3.website_enabled"].miss_label, "no_rule")


if __name__ == "__main__":
    unittest.main()
