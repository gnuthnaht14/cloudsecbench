"""Unit tests for `harness/report.py` and offline bench score/report rerun."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from harness import cli
from harness.config import ContractError
from harness.report import generate_run_report, render_html_report, render_markdown_report
from harness.scoring import write_stability

REPO_ROOT = Path(__file__).resolve().parent.parent
M1_RUN_DIR = REPO_ROOT / "results" / "r20261124-2"


class TestReport(unittest.TestCase):
    def test_report_generation_markdown_and_html_with_svg(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp) / "results"
            rdir = results_dir / "r20261205-1"
            (rdir / "scores").mkdir(parents=True)
            (rdir / "run.json").write_text(
                json.dumps({
                    "run_id": "r20261205-1",
                    "purpose": "main",
                    "region": "us-east-1",
                    "git_commit": "abc1234",
                    "git_dirty": False,
                }),
                encoding="utf-8",
            )
            (rdir / "scores" / "metrics.json").write_text(
                json.dumps({
                    "schema": "cloudsecbench.metrics/1",
                    "run_id": "r20261205-1",
                    "yield": {"candidates": 3, "included": 2, "excluded": [{"gt_id": "eks.out_of_date", "reason": "verify_a_false", "status": "excluded"}]},
                    "warnings": ["sample warning"],
                    "tracks": {
                        "runtime": {
                            "prowler": {
                                "gt": 2, "na": 0, "checkable": 2, "tp": 2, "fn": 0, "fp": 0, "tn": 2,
                                "miss_labels": {"no_rule": 0, "tool_error": 0, "rule_missed": 0},
                                "coverage": 1.0, "recall_app": 1.0, "tpr": 1.0, "tpr_ci95": [0.34238, 1.0],
                                "fpr": 0.0, "youden_j": 1.0, "precision": 1.0, "f1": 1.0,
                                "macro_by_category": {"categories": 1, "tpr": 1.0, "fpr": 0.0, "youden_j": 1.0, "coverage": 1.0, "recall_app": 1.0},
                                "subset_cis_fsbp": {"gt": 2, "checkable": 2, "tp": 2, "fn": 0, "fp": 0, "tn": 2, "tpr": 1.0, "tpr_ci95": [0.34238, 1.0], "fpr": 0.0, "youden_j": 1.0, "coverage": 1.0, "recall_app": 1.0, "precision": 1.0, "f1": 1.0, "miss_labels": {"no_rule": 0, "tool_error": 0, "rule_missed": 0}},
                                "by_category": {"public_access": {"gt": 2, "checkable": 2, "tp": 2, "fn": 0, "fp": 0, "tn": 2, "tpr": 1.0, "fpr": 0.0}},
                            },
                            "scoutsuite": {
                                "gt": 2, "na": 0, "checkable": 1, "tp": 1, "fn": 1, "fp": 0, "tn": 1,
                                "miss_labels": {"no_rule": 1, "tool_error": 0, "rule_missed": 0},
                                "coverage": 0.5, "recall_app": 1.0, "tpr": 0.5, "tpr_ci95": [0.09453, 0.90547],
                                "fpr": 0.0, "youden_j": 0.5, "precision": 1.0, "f1": 0.666667,
                                "macro_by_category": {"categories": 1, "tpr": 0.5, "fpr": 0.0, "youden_j": 0.5, "coverage": 0.5, "recall_app": 1.0},
                                "subset_cis_fsbp": {"gt": 2, "checkable": 1, "tp": 1, "fn": 1, "fp": 0, "tn": 1, "tpr": 0.5, "tpr_ci95": [0.09453, 0.90547], "fpr": 0.0, "youden_j": 0.5, "coverage": 0.5, "recall_app": 1.0, "precision": 1.0, "f1": 0.666667, "miss_labels": {"no_rule": 1, "tool_error": 0, "rule_missed": 0}},
                                "by_category": {"public_access": {"gt": 2, "checkable": 1, "tp": 1, "fn": 1, "fp": 0, "tn": 1, "tpr": 0.5, "fpr": 0.0}},
                            },
                        }
                    },
                    "track_summaries": {
                        "runtime": {
                            "tools": ["prowler", "scoutsuite"],
                            "gt_ids": ["s3.s3_public", "sns.topic_world_policy"],
                            "union_tp": ["s3.s3_public", "sns.topic_world_policy"],
                            "union_tpr": 1.0,
                            "missed_by_all": [],
                            "unique_tp": {"prowler": ["sns.topic_world_policy"], "scoutsuite": []},
                        }
                    },
                }),
                encoding="utf-8",
            )
            (rdir / "scores" / "pairwise.csv").write_text(
                "track,tool_a,tool_b,n,only_a,only_b,p_value\nruntime,prowler,scoutsuite,2,1,0,1\n",
                encoding="utf-8",
            )
            (rdir / "scores" / "outcomes.csv").write_text(
                "run_id,track,tool,gt_id,in_gt,na,outcome_a,outcome_b\n"
                "r20261205-1,runtime,prowler,s3.s3_public,true,false,TP,TN\n",
                encoding="utf-8",
            )

            md_path, html_path = generate_run_report(rdir, results_dir=results_dir)
            self.assertTrue(md_path.is_file())
            self.assertTrue(html_path.is_file())
            md_text = md_path.read_text(encoding="utf-8")
            html_text = html_path.read_text(encoding="utf-8")

            self.assertIn("Wilson 95% CI", md_text)
            self.assertIn("TPR (cis+fsbp)", md_text)
            self.assertIn("synthetic ENV A:ENV B ratio", md_text)
            self.assertIn("Pairwise Exact McNemar Tests", md_text)
            self.assertIn("Miss Decomposition", md_text)
            self.assertIn("<svg", html_text)
            self.assertIn("CloudSecBench Run Report: r20261205-1", html_text)

    def test_offline_rerun_m1_artifacts_without_aws(self) -> None:
        if not M1_RUN_DIR.is_dir():
            self.skipTest("M1 run results/r20261124-2 not present")
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            shutil.copytree(REPO_ROOT / "benchmark" / "mappings", repo / "benchmark" / "mappings")
            shutil.copytree(M1_RUN_DIR, repo / "results" / "r20261124-2")

            deps = cli.RuntimeDeps(repo_root=repo, environ={})
            self.assertEqual(cli.main(["score", "--run-id", "r20261124-2"], deps=deps), 0)
            self.assertEqual(cli.main(["report", "--run-id", "r20261124-2"], deps=deps), 0)

            rdir = repo / "results" / "r20261124-2"
            metrics = json.loads((rdir / "scores" / "metrics.json").read_text(encoding="utf-8"))
            pm = metrics["tracks"]["runtime"]["prowler"]
            self.assertEqual(pm["tp"], 5)
            self.assertEqual(pm["tn"], 5)
            self.assertEqual(pm["tpr_ci95"], [0.565518, 1.0])
            self.assertTrue((rdir / "scores" / "pairwise.csv").is_file())
            self.assertTrue((repo / "results" / "summary" / "stability.json").is_file())
            self.assertTrue((rdir / "report" / "summary.md").is_file())
            self.assertTrue((rdir / "report" / "report.html").is_file())

    def test_invalid_metrics_schema_raises_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rdir = Path(tmp) / "r_bad"
            (rdir / "scores").mkdir(parents=True)
            (rdir / "scores" / "metrics.json").write_text(json.dumps({"schema": "wrong/1"}), encoding="utf-8")
            with self.assertRaises(ContractError) as ctx:
                render_markdown_report(rdir)
            self.assertEqual(ctx.exception.exit_code, 2)


if __name__ == "__main__":
    unittest.main()
