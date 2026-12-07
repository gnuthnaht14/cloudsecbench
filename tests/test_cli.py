"""Unit tests for `harness/cli.py`, `harness/runs.py`, and pre-flight safety guards."""
from __future__ import annotations

import csv
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import boto3
import yaml
from botocore.stub import Stubber

from harness import cli, runs
from harness.adapters.base import FINDING_SCHEMA, Finding, RunResult, ScanContext
from harness.config import ContractError

ACCOUNT_ID = "111111111111"
REGION = "ap-southeast-2"
RUN_ID = "r20261124-1"


def _make_stub_session(
    *,
    sts_account: str = ACCOUNT_ID,
    budget_usd: float = 12.5,
    s3_public_is_public: bool = True,
    leftover_bucket: str | None = None,
    mode: str = "verify",
) -> boto3.Session:
    session = boto3.Session(region_name=REGION)
    clients: dict[str, object] = {}
    orig_client = session.client

    def get_client(service_name: str, **kwargs):
        key = service_name
        if key not in clients:
            clients[key] = orig_client(service_name, **kwargs)
        return clients[key]

    session.client = get_client  # type: ignore[method-assign]

    sts_s = Stubber(get_client("sts"))
    sts_s.add_response(
        "get_caller_identity",
        {"UserId": "AROA0123456789ABCDEFG", "Account": sts_account, "Arn": f"arn:aws:sts::{sts_account}:role/deploy"},
    )
    sts_s.activate()

    budgets_s = Stubber(get_client("budgets"))
    budgets_s.add_response(
        "describe_budget",
        {
            "Budget": {
                "BudgetName": "cloudsecbench-budget",
                "BudgetType": "COST",
                "TimeUnit": "MONTHLY",
                "CalculatedSpend": {"ActualSpend": {"Amount": str(budget_usd), "Unit": "USD"}},
            }
        },
        {"AccountId": ACCOUNT_ID, "BudgetName": "cloudsecbench-budget"},
    )
    budgets_s.activate()

    s3_s = Stubber(get_client("s3"))
    if mode == "verify":
        s3_s.add_response("get_bucket_policy_status", {"PolicyStatus": {"IsPublic": s3_public_is_public}})
    elif mode == "cleanup":
        buckets = [{"Name": leftover_bucket}] if leftover_bucket else []
        s3_s.add_response("list_buckets", {"Buckets": buckets})
    s3_s.activate()

    tag_s = Stubber(get_client("resourcegroupstaggingapi"))
    tag_s.add_response("get_resources", {"ResourceTagMappingList": [], "PaginationToken": ""})
    tag_s.activate()

    kms_s = Stubber(get_client("kms"))
    kms_s.add_response("list_keys", {"Keys": [], "Truncated": False})
    kms_s.add_response("list_aliases", {"Aliases": [], "Truncated": False})
    kms_s.activate()

    iam_s = Stubber(get_client("iam"))
    iam_s.add_response("list_groups", {"Groups": [], "IsTruncated": False})
    iam_s.add_response("list_users", {"Users": [], "IsTruncated": False})
    iam_s.add_response("list_roles", {"Roles": [], "IsTruncated": False})
    iam_s.add_response("list_policies", {"Policies": [], "IsTruncated": False})
    iam_s.add_client_error("get_account_password_policy", service_error_code="NoSuchEntity")
    iam_s.activate()

    logs_s = Stubber(get_client("logs"))
    logs_s.add_response("describe_log_groups", {"logGroups": []})
    logs_s.activate()

    cfn_s = Stubber(get_client("cloudformation"))
    cfn_s.add_response("list_stacks", {"StackSummaries": []})
    cfn_s.activate()

    ecr_s = Stubber(get_client("ecr"))
    ecr_s.add_response("describe_repositories", {"repositories": []})
    ecr_s.activate()

    elb_s = Stubber(get_client("elb"))
    elb_s.add_response("describe_load_balancers", {"LoadBalancerDescriptions": []})
    elb_s.activate()

    ec2_s = Stubber(get_client("ec2"))
    ec2_s.add_response("get_ebs_encryption_by_default", {"EbsEncryptionByDefault": False})
    ec2_s.activate()

    return session


def _setup_fake_repo(tmp_dir: Path) -> Path:
    (tmp_dir / "sadcloud").mkdir(parents=True)
    (tmp_dir / "benchmark" / "env_b").mkdir(parents=True)
    (tmp_dir / "benchmark" / "mappings" / "capability").mkdir(parents=True)
    (tmp_dir / "results").mkdir(parents=True)

    gt_doc = {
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
                "deploy_status": "reported_ok",
                "reproducible": "yes",
                "corpus": "mvp",
                "env_a_variant": "A1",
                "resource": {"type": "AWS::S3::Bucket", "tf_address": "module.s3.aws_s3_bucket.public[0]"},
                "verify": "s3.bucket_policy_is_public",
                "twin": "aws_s3_bucket.s3_public_twin[0]",
            }
        ],
    }
    (tmp_dir / "benchmark" / "mappings" / "sadcloud_groundtruth.yaml").write_text(
        yaml.safe_dump(gt_doc, sort_keys=False), encoding="utf-8"
    )
    cap_doc = {
        "schema_version": 1,
        "tool": "prowler",
        "tool_version": "5.48.0",
        "track": "runtime",
        "built_from": "test",
        "rules": {"s3_bucket_public_access": ["s3.s3_public"]},
    }
    (tmp_dir / "benchmark" / "mappings" / "capability" / "prowler.yaml").write_text(
        yaml.safe_dump(cap_doc, sort_keys=False), encoding="utf-8"
    )
    return tmp_dir


def _fake_prowler_adapter():
    def run_fn(ctx: ScanContext) -> RunResult:
        ctx.raw_dir.mkdir(parents=True, exist_ok=True)
        return RunResult(tool="prowler", env=ctx.env, exit_code=3, raw_dir=ctx.raw_dir, duration_seconds=0.1)

    def norm_fn(raw_dir: Path, ctx: ScanContext):
        if ctx.env == "A1":
            return (
                [
                    Finding(
                        schema=FINDING_SCHEMA,
                        run_id=ctx.run_id,
                        env="A1",
                        tool="prowler",
                        track="runtime",
                        rule_id="s3_bucket_public_access",
                        status="FAIL",
                        account_id=ACCOUNT_ID,
                        region=REGION,
                        resource_arn="arn:aws:s3:::a1-pub-bucket",
                        resource_id="a1-pub-bucket",
                        tf_address=None,
                        raw_ref="raw/prowler/prowler.ocsf.json#0",
                    )
                ],
                [],
                0,
            )
        return ([], [], 0)

    return SimpleNamespace(
        NAME="prowler",
        TRACK="runtime",
        PINNED_VERSION="5.48.0",
        installed_version=lambda: "5.48.0",
        run=run_fn,
        normalize=lambda raw_dir, ctx: norm_fn(raw_dir, ctx)[:2],
        normalize_with_stats=norm_fn,
    )


def _make_deps(
    repo: Path,
    *,
    sts_account: str = ACCOUNT_ID,
    region: str | None = REGION,
    budget_usd: float = 10.0,
    git_dirty: bool = False,
    other_state_busy: bool = False,
    leftover_in_a1: str | None = None,
) -> cli.RuntimeDeps:
    env_map = {"CLOUDSECBENCH_ACCOUNT_ID": ACCOUNT_ID}
    if region is not None:
        env_map["CLOUDSECBENCH_REGION"] = region

    def sess_factory(profile: str, reg: str):
        is_b = False
        return _make_stub_session(
            sts_account=sts_account,
            budget_usd=budget_usd,
            s3_public_is_public=not is_b,
            leftover_bucket=leftover_in_a1,
        )

    # Track scan-prowler session sequence (baseline receives account_id directly):
    # 0 = A1 verify, 1 = A1 scan, 2 = A1 cleanup, 3 = B verify, 4 = B scan, 5 = B cleanup
    call_counter = {"idx": 0}

    def smart_session_factory(profile: str, reg: str):
        if profile == "cloudsecbench-scan-prowler":
            idx = call_counter["idx"]
            call_counter["idx"] += 1
            mode = "cleanup" if idx in (2, 5) else "verify"
            is_b_verify = idx == 3
            return _make_stub_session(
                sts_account=sts_account,
                budget_usd=budget_usd,
                s3_public_is_public=not is_b_verify,
                leftover_bucket=leftover_in_a1,
                mode=mode,
            )
        return sess_factory(profile, reg)

    def show_json_fn(root_dir: Path | str, target: str | None = None):
        if target is not None:
            return {"format_version": "1.0", "planned_values": {}}
        if Path(root_dir).name == "env_b":
            return {
                "format_version": "1.0",
                "values": {
                    "root_module": {
                        "resources": [
                            {
                                "address": "aws_s3_bucket.s3_public_twin[0]",
                                "mode": "managed",
                                "type": "aws_s3_bucket",
                                "values": {
                                    "id": "b-pub-twin",
                                    "bucket": "b-pub-twin",
                                    "arn": "arn:aws:s3:::b-pub-twin",
                                },
                            }
                        ],
                        "child_modules": [],
                    }
                },
            }
        return {
            "format_version": "1.0",
            "values": {
                "root_module": {
                    "resources": [],
                    "child_modules": [
                        {
                            "address": "module.s3",
                            "resources": [
                                {
                                    "address": "module.s3.aws_s3_bucket.public[0]",
                                    "mode": "managed",
                                    "type": "aws_s3_bucket",
                                    "values": {
                                        "id": "a1-pub-bucket",
                                        "bucket": "a1-pub-bucket",
                                        "arn": "arn:aws:s3:::a1-pub-bucket",
                                    },
                                }
                            ],
                        }
                    ],
                }
            },
        }

    deps = cli.RuntimeDeps(
        repo_root=repo,
        environ=env_map,
        session_factory=smart_session_factory,
        git_state_fn=lambda _: ("deadbeef1234", git_dirty),
        state_has_resources_fn=lambda _: other_state_busy,
        plan_to_file_fn=lambda *a, **kw: None,
        apply_saved_plan_fn=lambda *a, **kw: None,
        destroy_fn=lambda *a, **kw: None,
        show_json_fn=show_json_fn,
        sleep_fn=lambda _: None,
        registry={"prowler": _fake_prowler_adapter()},
    )
    return deps


class TestCLI(unittest.TestCase):
    def test_guards_exit_3_before_any_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _setup_fake_repo(Path(tmp))

            # 1. Missing --live on L2 commands
            deps = _make_deps(repo)
            self.assertEqual(
                cli.main(["run", "--run-id", RUN_ID, "--envs", "A1", "--tools", "prowler", "--purpose", "m1"], deps=deps),
                3,
            )
            self.assertEqual(cli.main(["deploy", "--run-id", RUN_ID, "--env", "A1"], deps=deps), 3)
            self.assertEqual(cli.main(["destroy", "--run-id", RUN_ID, "--env", "A1"], deps=deps), 3)

            # 2. Account mismatch
            deps_bad_acct = _make_deps(repo, sts_account="999999999999")
            self.assertEqual(
                cli.main(["run", "--run-id", RUN_ID, "--envs", "A1", "--tools", "prowler", "--purpose", "m1", "--live"], deps=deps_bad_acct),
                3,
            )

            # 3. Missing CLOUDSECBENCH_REGION
            deps_no_reg = _make_deps(repo, region=None)
            self.assertEqual(
                cli.main(["run", "--run-id", RUN_ID, "--envs", "A1", "--tools", "prowler", "--purpose", "m1", "--live"], deps=deps_no_reg),
                3,
            )

            # 4. Budget >= 75 USD
            deps_budget = _make_deps(repo, budget_usd=75.0)
            self.assertEqual(
                cli.main(["run", "--run-id", RUN_ID, "--envs", "A1", "--tools", "prowler", "--purpose", "m1", "--live"], deps=deps_budget),
                3,
            )

            # 5. Dirty git tree on formal run
            deps_dirty = _make_deps(repo, git_dirty=True)
            self.assertEqual(
                cli.main(["run", "--run-id", RUN_ID, "--envs", "A1", "--tools", "prowler", "--purpose", "m1", "--live"], deps=deps_dirty),
                3,
            )

            # 6. Another env state not empty (checked in deploy)
            rdir = repo / "results" / RUN_ID
            runs.write_run_metadata(
                rdir / "run.json",
                runs.RunMetadata(
                    schema=runs.RUN_SCHEMA,
                    run_id=RUN_ID,
                    purpose="dev",
                    created_at="2026-11-24T10:00:00Z",
                    git_commit="deadbeef",
                    git_dirty=True,
                    capability_commits={},
                    account_id=ACCOUNT_ID,
                    region=REGION,
                    envs=("A1", "B"),
                    tools=("prowler",),
                    enabled={"A1": ("s3.s3_public",), "B": ("s3.s3_public",)},
                ),
            )
            deps_busy = _make_deps(repo, other_state_busy=True)
            self.assertEqual(
                cli.main(["deploy", "--run-id", RUN_ID, "--env", "A1", "--live"], deps=deps_busy),
                3,
            )

            # 7. Previous env cleanup.json missing or non-empty
            deps_prev = _make_deps(repo, other_state_busy=False)
            self.assertEqual(
                cli.main(["deploy", "--run-id", RUN_ID, "--env", "B", "--live"], deps=deps_prev),
                3,
            )

    def test_end_to_end_run_m1_and_c09_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _setup_fake_repo(Path(tmp))
            deps = _make_deps(repo)

            rc = cli.main(
                [
                    "run",
                    "--run-id",
                    RUN_ID,
                    "--envs",
                    "A1,B",
                    "--tools",
                    "prowler",
                    "--purpose",
                    "m1",
                    "--live",
                    "--wait-seconds",
                    "0",
                ],
                deps=deps,
            )
            self.assertEqual(rc, 0)

            rdir = repo / "results" / RUN_ID
            meta = runs.load_run_metadata(rdir / "run.json")
            self.assertEqual(meta.purpose, "m1")
            self.assertEqual(meta.envs, ("A1", "B"))
            self.assertFalse(meta.git_dirty)
            self.assertTrue((rdir / "versions.json").is_file())

            steps = runs.load_steps(rdir)
            self.assertEqual(
                [s.step for s in steps],
                [
                    "baseline",
                    "plan", "apply", "index", "verify", "wait", "scan", "destroy", "cleanup",
                    "plan", "apply", "index", "verify", "wait", "scan", "destroy", "cleanup",
                    "score",
                    "report",
                ],
            )
            self.assertTrue(all(s.status == "ok" for s in steps))

            metrics = json.loads((rdir / "scores" / "metrics.json").read_text(encoding="utf-8"))
            m = metrics["tracks"]["runtime"]["prowler"]
            self.assertEqual(m["tp"], 1)
            self.assertEqual(m["fp"], 0)
            self.assertEqual(m["tn"], 1)

            with (rdir / "scores" / "outcomes.csv").open(encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["outcome_a"], "TP")
            self.assertEqual(rows[0]["outcome_b"], "TN")
            self.assertTrue((rdir / "scores" / "pairwise.csv").is_file())
            self.assertTrue((repo / "results" / "summary" / "stability.json").is_file())
            self.assertTrue((rdir / "report" / "summary.md").is_file())
            self.assertTrue((rdir / "report" / "report.html").is_file())

    def test_cleanup_leftovers_stops_run_with_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _setup_fake_repo(Path(tmp))
            deps = _make_deps(repo, leftover_in_a1="sadcloud-stray-bucket")
            rc = cli.main(
                [
                    "run",
                    "--run-id",
                    RUN_ID,
                    "--envs",
                    "A1,B",
                    "--tools",
                    "prowler",
                    "--purpose",
                    "m1",
                    "--live",
                    "--wait-seconds",
                    "0",
                ],
                deps=deps,
            )
            self.assertEqual(rc, 1)
            self.assertFalse((repo / "results" / RUN_ID / "B").exists())

    def test_c09_contract_rejection_and_cli_exit_2(self) -> None:
        with self.assertRaises(ContractError) as ctx:
            runs.RunMetadata.from_dict({"schema": "bad/1"})
        self.assertEqual(ctx.exception.exit_code, 2)

        with self.assertRaises(ContractError):
            runs.StepRecord.from_dict({"run_id": RUN_ID, "step": "bogus"})

        self.assertEqual(cli.main(["unknown-cmd"]), 2)


if __name__ == "__main__":
    unittest.main()
