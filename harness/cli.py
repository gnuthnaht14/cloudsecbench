"""CloudSecBench CLI (`python -m harness.cli <command>`)."""
from __future__ import annotations

import argparse
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

from benchmark.verify import VerifyReport, load_verify_report, run_verify, write_verify_report
from harness import config, runs, terraform
from harness.adapters import REGISTRY
from harness.adapters.base import (
    ScanContext,
    load_errors_jsonl,
    load_findings_jsonl,
    write_jsonl,
)
from harness.cleanup import check_leftovers, write_cleanup_report
from harness.config import (
    ALL_PURPOSES,
    DEPLOY_ENVS,
    ContractError,
    HarnessError,
    SafetyStopError,
    StepFailedError,
    utc_now_iso,
)
from harness.gt import GTEntry, load_capability, load_ground_truth
from harness.resource_index import (
    ResourceIndex,
    build_resource_index,
    load_resource_index,
    write_resource_index,
)
from harness.scoring import (
    ToolRunInputs,
    load_adjudications_csv,
    score_run,
    write_score_outputs,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


@dataclass
class RuntimeDeps:
    """Injectable external dependencies so unit tests can run without AWS/Terraform."""

    repo_root: Path = REPO_ROOT
    results_dir: Path = field(init=False)
    environ: dict[str, str] | None = None
    deploy_profile: str = "cloudsecbench-deploy"
    scan_profile_template: str = "cloudsecbench-scan-{tool}"
    session_factory: Callable[[str, str], Any] = config.session_for_profile
    git_state_fn: Callable[[Path | str], tuple[str, bool]] = config.get_git_state
    state_has_resources_fn: Callable[[Path | str], bool] = terraform.state_has_resources
    plan_to_file_fn: Callable[..., None] = terraform.plan_to_file
    apply_saved_plan_fn: Callable[..., None] = terraform.apply_saved_plan
    destroy_fn: Callable[..., None] = terraform.destroy
    show_json_fn: Callable[..., dict[str, Any]] = terraform.show_json
    sleep_fn: Callable[[float], None] = time.sleep
    registry: dict[str, Any] = field(default_factory=lambda: dict(REGISTRY))

    def __post_init__(self) -> None:
        self.results_dir = self.repo_root / "results"

    def env_roots(self) -> dict[str, Path]:
        return {
            "A1": self.repo_root / "sadcloud",
            "A2": self.repo_root / "sadcloud",
            "B": self.repo_root / "benchmark" / "env_b",
        }

    def deploy_region(self) -> str:
        import os

        env_map = os.environ if self.environ is None else self.environ
        region = (env_map.get(config.ENV_REGION) or "").strip()
        if not region:
            raise SafetyStopError(f"{config.ENV_REGION} is not set (no default region is permitted)")
        return region


def _csv_list(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def _validate_tools(tools: Sequence[str], registry: dict[str, Any]) -> list[str]:
    if not tools:
        raise ContractError("At least one tool must be specified")
    unknown = [t for t in tools if t not in registry]
    if unknown:
        raise ContractError(f"Unknown tool(s): {unknown}. Available: {sorted(registry)}")
    return list(tools)


def _init_run_dir(
    *,
    deps: RuntimeDeps,
    run_id: str,
    purpose: str,
    envs: Sequence[str],
    tools: Sequence[str],
    account_id: str,
    region: str,
    gt_entries: dict[str, GTEntry],
) -> tuple[Path, runs.RunMetadata]:
    rdir = runs.run_dir_for(deps.results_dir, run_id)
    run_json_path = rdir / "run.json"
    if run_json_path.is_file():
        return rdir, runs.load_run_metadata(run_json_path)

    commit, is_dirty = config.require_git_clean(
        purpose, repo_root=deps.repo_root, git_state_fn=deps.git_state_fn
    )
    cap_commits = {
        t: runs.capability_commit(deps.repo_root, t)
        for t in tools
    }
    enabled = runs.resolve_enabled_by_env(gt_entries, envs, purpose)
    meta = runs.RunMetadata(
        schema=runs.RUN_SCHEMA,
        run_id=run_id,
        purpose=purpose,
        created_at=utc_now_iso(),
        git_commit=commit,
        git_dirty=is_dirty,
        capability_commits=cap_commits,
        account_id=account_id,
        region=region,
        envs=tuple(envs),
        tools=tuple(tools),
        enabled=enabled,
    )
    runs.write_run_metadata(run_json_path, meta)

    tool_versions: dict[str, str] = {}
    for t in tools:
        mod = deps.registry[t]
        try:
            tool_versions[t] = mod.installed_version()
        except Exception:
            tool_versions[t] = getattr(mod, "PINNED_VERSION", "")
    versions = runs.collect_versions(
        run_id, tools, repo_root=deps.repo_root, tool_versions=tool_versions
    )
    runs.write_versions(rdir / "versions.json", versions)
    return rdir, meta


def cmd_baseline(
    *,
    run_id: str,
    tools: Sequence[str],
    deps: RuntimeDeps,
    account_id: str | None = None,
    region: str | None = None,
) -> int:
    _validate_tools(tools, deps.registry)
    reg = region or deps.deploy_region()
    acct = account_id
    if acct is None:
        first_profile = deps.scan_profile_template.format(tool=tools[0])
        sess = deps.session_factory(first_profile, reg)
        acct, reg = config.require_account_and_region(sess, environ=deps.environ)

    rdir = runs.run_dir_for(deps.results_dir, run_id)
    for tool_name in tools:
        mod = deps.registry[tool_name]
        raw_dir = rdir / "baseline" / "raw" / tool_name
        norm_dir = rdir / "baseline" / "normalized"
        ctx = ScanContext(
            run_id=run_id,
            env="baseline",
            account_id=acct,
            region=reg,
            raw_dir=raw_dir,
            aws_profile=deps.scan_profile_template.format(tool=tool_name),
        )
        t0 = utc_now_iso()
        run_res = mod.run(ctx)
        if hasattr(mod, "normalize_with_stats"):
            findings, norm_errors, dropped = mod.normalize_with_stats(raw_dir, ctx)
        else:
            findings, norm_errors = mod.normalize(raw_dir, ctx)
            dropped = 0
        all_errors = list(run_res.errors) + list(norm_errors)
        write_jsonl(norm_dir / f"{tool_name}.findings.jsonl", findings)
        write_jsonl(norm_dir / f"{tool_name}.errors.jsonl", all_errors)
        t1 = utc_now_iso()
        runs.append_step(
            rdir,
            runs.StepRecord(
                run_id=run_id,
                env="baseline",
                step="baseline",
                tool=tool_name,
                started_at=t0,
                ended_at=t1,
                status="ok" if not run_res.errors else "failed",
                detail=f"findings={len(findings)}, errors={len(all_errors)}, dropped_non_binary={dropped}",
            ),
        )
    return config.EXIT_OK


def cmd_deploy(
    *,
    run_id: str,
    env_name: str,
    live: bool,
    deps: RuntimeDeps,
) -> int:
    config.require_live(live, "deploy")
    if env_name not in DEPLOY_ENVS:
        raise ContractError(f"Invalid --env {env_name!r}; expected one of {DEPLOY_ENVS}")

    reg = deps.deploy_region()
    sess = deps.session_factory(deps.deploy_profile, reg)
    acct, reg = config.require_account_and_region(sess, environ=deps.environ)

    rdir = runs.run_dir_for(deps.results_dir, run_id)
    meta = runs.load_run_metadata(rdir / "run.json")
    config.require_git_clean(
        meta.purpose,
        repo_root=deps.repo_root,
        git_state_fn=deps.git_state_fn if deps.environ is not None else None,
        ignore_paths=(f"results/{run_id}",),
    )
    config.require_budget_under_limit(sess, acct, environ=deps.environ)
    roots = deps.env_roots()
    config.require_other_envs_empty(
        env_name, env_roots=roots, state_has_resources_fn=deps.state_has_resources_fn
    )
    config.require_previous_cleanup_empty(rdir, meta.envs, env_name)

    gt_entries = load_ground_truth(
        deps.repo_root / "benchmark" / "mappings" / "sadcloud_groundtruth.yaml",
        root=deps.repo_root,
        check_repo=False,
    )
    enabled_ids = list(meta.enabled.get(env_name, ()))
    for gid in enabled_ids:
        if gid not in gt_entries:
            raise ContractError(f"Enabled GT id {gid!r} does not exist in ground truth")
        if env_name in ("A1", "A2") and gt_entries[gid].env_a_variant != env_name:
            raise ContractError(
                f"Enabled GT id {gid!r} has variant {gt_entries[gid].env_a_variant!r}, not {env_name!r}"
            )

    root_dir = roots[env_name]
    env_dir = rdir / env_name
    env_dir.mkdir(parents=True, exist_ok=True)
    plan_bin = env_dir / "plan.tfplan"
    plan_json_path = env_dir / "plan.json"

    creds_env: dict[str, str] = {}
    if deps.deploy_profile and deps.environ is None:
        creds_env = config.export_profile_credentials(deps.deploy_profile, reg)

    try:
        t0 = utc_now_iso()
        try:
            deps.plan_to_file_fn(
                root_dir,
                plan_bin,
                aws_region=reg,
                env_name=env_name,
                run_id=run_id,
                enabled_findings=enabled_ids,
                env_vars=creds_env,
            )
            plan_doc = deps.show_json_fn(root_dir, str(plan_bin))
            config.write_json(plan_json_path, plan_doc)
            runs.append_step(
                rdir,
                runs.StepRecord(run_id, env_name, "plan", None, t0, utc_now_iso(), "ok", f"enabled={len(enabled_ids)}"),
            )
        except Exception as exc:
            runs.append_step(rdir, runs.StepRecord(run_id, env_name, "plan", None, t0, utc_now_iso(), "failed", str(exc)))
            raise

        t_apply = utc_now_iso()
        try:
            deps.apply_saved_plan_fn(root_dir, plan_bin, env_vars=creds_env)
            runs.append_step(rdir, runs.StepRecord(run_id, env_name, "apply", None, t_apply, utc_now_iso(), "ok", ""))
        except Exception as exc:
            runs.append_step(rdir, runs.StepRecord(run_id, env_name, "apply", None, t_apply, utc_now_iso(), "failed", str(exc)))
            # Apply failed partway -> destroy immediately
            try:
                deps.destroy_fn(
                    root_dir,
                    aws_region=reg,
                    env_name=env_name,
                    run_id=run_id,
                    enabled_findings=enabled_ids,
                    env_vars=creds_env,
                )
            except Exception:
                pass
            raise
    finally:
        if plan_bin.exists():
            plan_bin.unlink()

    t_idx = utc_now_iso()
    try:
        state_json = deps.show_json_fn(root_dir)
        idx = build_resource_index(
            state_json,
            gt_entries,
            run_id=run_id,
            env=env_name,
            account_id=acct,
            region=reg,
            enabled_ids=enabled_ids,
        )
        write_resource_index(env_dir / "resource_index.json", idx)
        runs.append_step(
            rdir,
            runs.StepRecord(run_id, env_name, "index", None, t_idx, utc_now_iso(), "ok", f"entries={len(idx.entries)}"),
        )
    except Exception as exc:
        runs.append_step(rdir, runs.StepRecord(run_id, env_name, "index", None, t_idx, utc_now_iso(), "failed", str(exc)))
        raise

    return config.EXIT_OK


def cmd_verify(*, run_id: str, env_name: str, deps: RuntimeDeps) -> int:
    if env_name not in DEPLOY_ENVS:
        raise ContractError(f"Invalid --env {env_name!r}; expected one of {DEPLOY_ENVS}")
    reg = deps.deploy_region()
    sess = deps.session_factory(deps.scan_profile_template.format(tool="prowler"), reg)
    config.require_account_and_region(sess, environ=deps.environ)

    rdir = runs.run_dir_for(deps.results_dir, run_id)
    idx = load_resource_index(rdir / env_name / "resource_index.json")
    gt_entries = load_ground_truth(
        deps.repo_root / "benchmark" / "mappings" / "sadcloud_groundtruth.yaml",
        root=deps.repo_root,
        check_repo=False,
    )
    t0 = utc_now_iso()
    report = run_verify(sess, idx, gt_entries)
    write_verify_report(rdir / env_name / "verify.json", report)
    errors = sum(1 for r in report.results.values() if r.value is None)
    runs.append_step(
        rdir,
        runs.StepRecord(
            run_id,
            env_name,
            "verify",
            None,
            t0,
            utc_now_iso(),
            "ok" if errors == 0 else "failed",
            f"total={len(report.results)}, errors={errors}",
        ),
    )
    return config.EXIT_OK


def cmd_scan(*, run_id: str, env_name: str, tools: Sequence[str], deps: RuntimeDeps) -> int:
    if env_name not in DEPLOY_ENVS:
        raise ContractError(f"Invalid --env {env_name!r}; expected one of {DEPLOY_ENVS}")
    _validate_tools(tools, deps.registry)

    rdir = runs.run_dir_for(deps.results_dir, run_id)
    meta = runs.load_run_metadata(rdir / "run.json")
    acct = meta.account_id
    reg = meta.region

    if any(deps.registry[t].TRACK == "runtime" for t in tools):
        reg = deps.deploy_region()
        sess = deps.session_factory(deps.scan_profile_template.format(tool=tools[0]), reg)
        acct, reg = config.require_account_and_region(sess, environ=deps.environ)

    for tool_name in tools:
        mod = deps.registry[tool_name]
        raw_dir = rdir / env_name / "raw" / tool_name
        norm_dir = rdir / env_name / "normalized"
        ctx = ScanContext(
            run_id=run_id,
            env=env_name,
            account_id=acct,
            region=reg,
            raw_dir=raw_dir,
            aws_profile=deps.scan_profile_template.format(tool=tool_name) if mod.TRACK == "runtime" else None,
            plan_json=(rdir / env_name / "plan.json") if mod.TRACK == "iac" else None,
        )
        t0 = utc_now_iso()
        run_res = mod.run(ctx)
        if hasattr(mod, "normalize_with_stats"):
            findings, norm_errors, dropped = mod.normalize_with_stats(raw_dir, ctx)
        else:
            findings, norm_errors = mod.normalize(raw_dir, ctx)
            dropped = 0
        all_errors = list(run_res.errors) + list(norm_errors)
        write_jsonl(norm_dir / f"{tool_name}.findings.jsonl", findings)
        write_jsonl(norm_dir / f"{tool_name}.errors.jsonl", all_errors)
        runs.append_step(
            rdir,
            runs.StepRecord(
                run_id,
                env_name,
                "scan",
                tool_name,
                t0,
                utc_now_iso(),
                "ok" if not run_res.errors else "failed",
                f"findings={len(findings)}, errors={len(all_errors)}, dropped_non_binary={dropped}",
            ),
        )
    return config.EXIT_OK


def cmd_destroy(*, run_id: str, env_name: str, live: bool, deps: RuntimeDeps) -> int:
    config.require_live(live, "destroy")
    if env_name not in DEPLOY_ENVS:
        raise ContractError(f"Invalid --env {env_name!r}; expected one of {DEPLOY_ENVS}")

    reg = deps.deploy_region()
    sess = deps.session_factory(deps.deploy_profile, reg)
    config.require_account_and_region(sess, environ=deps.environ)

    rdir = runs.run_dir_for(deps.results_dir, run_id)
    meta = runs.load_run_metadata(rdir / "run.json")
    root_dir = deps.env_roots()[env_name]
    enabled_ids = list(meta.enabled.get(env_name, ()))

    creds_env: dict[str, str] = {}
    if deps.deploy_profile and deps.environ is None:
        creds_env = config.export_profile_credentials(deps.deploy_profile, reg)

    t0 = utc_now_iso()
    try:
        deps.destroy_fn(
            root_dir,
            aws_region=reg,
            env_name=env_name,
            run_id=run_id,
            enabled_findings=enabled_ids,
            env_vars=creds_env,
        )
        runs.append_step(rdir, runs.StepRecord(run_id, env_name, "destroy", None, t0, utc_now_iso(), "ok", ""))
    except Exception as exc:
        runs.append_step(rdir, runs.StepRecord(run_id, env_name, "destroy", None, t0, utc_now_iso(), "failed", str(exc)))
        raise
    return config.EXIT_OK


def cmd_cleanup(*, run_id: str, env_name: str, deps: RuntimeDeps) -> int:
    if env_name not in DEPLOY_ENVS:
        raise ContractError(f"Invalid --env {env_name!r}; expected one of {DEPLOY_ENVS}")
    reg = deps.deploy_region()
    sess = deps.session_factory(deps.scan_profile_template.format(tool="prowler"), reg)
    rdir = runs.run_dir_for(deps.results_dir, run_id)

    t0 = utc_now_iso()
    report = check_leftovers(sess, run_id=run_id, env=env_name, environ=deps.environ)
    write_cleanup_report(rdir / env_name / "cleanup.json", report)
    runs.append_step(
        rdir,
        runs.StepRecord(
            run_id,
            env_name,
            "cleanup",
            None,
            t0,
            utc_now_iso(),
            "ok" if report.is_empty else "failed",
            f"is_empty={report.is_empty}",
        ),
    )
    if not report.is_empty:
        raise StepFailedError(f"Cleanup check for {env_name} found leftover resources")
    return config.EXIT_OK


def cmd_score(*, run_id: str, deps: RuntimeDeps) -> int:
    rdir = runs.run_dir_for(deps.results_dir, run_id)
    meta = runs.load_run_metadata(rdir / "run.json")
    gt_entries = load_ground_truth(
        deps.repo_root / "benchmark" / "mappings" / "sadcloud_groundtruth.yaml",
        root=deps.repo_root,
        check_repo=False,
    )

    indices: dict[str, ResourceIndex] = {}
    verifies: dict[str, VerifyReport] = {}
    for env_name in meta.envs:
        indices[env_name] = load_resource_index(rdir / env_name / "resource_index.json")
        verifies[env_name] = load_verify_report(rdir / env_name / "verify.json")

    tool_inputs: list[ToolRunInputs] = []
    for tool_name in meta.tools:
        cap_path = deps.repo_root / "benchmark" / "mappings" / "capability" / f"{tool_name}.yaml"
        cap = load_capability(cap_path, known_gt_ids=gt_entries.keys(), expected_tool=tool_name)
        findings_by_env = {}
        errors_by_env = {}
        for env_name in meta.envs:
            f_path = rdir / env_name / "normalized" / f"{tool_name}.findings.jsonl"
            e_path = rdir / env_name / "normalized" / f"{tool_name}.errors.jsonl"
            findings_by_env[env_name] = load_findings_jsonl(f_path) if f_path.is_file() else []
            errors_by_env[env_name] = load_errors_jsonl(e_path) if e_path.is_file() else []

        base_path = rdir / "baseline" / "normalized" / f"{tool_name}.findings.jsonl"
        base_findings = load_findings_jsonl(base_path) if base_path.is_file() else None
        tool_inputs.append(
            ToolRunInputs(
                tool=tool_name,
                track=cap.track,
                capability=cap,
                findings_by_env=findings_by_env,
                errors_by_env=errors_by_env,
                baseline_findings=base_findings,
            )
        )

    adj_path = deps.results_dir / "adjudication.csv"
    adjs = load_adjudications_csv(adj_path) if adj_path.is_file() else []

    t0 = utc_now_iso()
    res = score_run(
        run_id=run_id,
        account_id=meta.account_id,
        region=meta.region,
        gt_entries=gt_entries,
        resource_indices=indices,
        verify_reports=verifies,
        tool_inputs=tool_inputs,
        adjudications=adjs,
    )
    write_score_outputs(rdir / "scores", res)
    runs.append_step(
        rdir,
        runs.StepRecord(
            run_id, None, "score", None, t0, utc_now_iso(), "ok", f"outcomes={len(res.outcomes)}"
        ),
    )
    return config.EXIT_OK


def cmd_report(*, run_id: str, deps: RuntimeDeps) -> int:
    import json

    rdir = runs.run_dir_for(deps.results_dir, run_id)
    metrics_path = rdir / "scores" / "metrics.json"
    if not metrics_path.is_file():
        raise ContractError(f"Missing scores/metrics.json at {metrics_path}")
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))

    t0 = utc_now_iso()
    lines = [
        f"# CloudSecBench Run Report: {run_id}",
        "",
        "| Track | Tool | GT | Checkable | TP | FN | FP | TN | TPR | FPR | J |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for track, tools_map in sorted(metrics.get("tracks", {}).items()):
        for tool_name, m in sorted(tools_map.items()):
            lines.append(
                f"| {track} | {tool_name} | {m['gt']} | {m['checkable']} | "
                f"{m['tp']} | {m['fn']} | {m['fp']} | {m['tn']} | "
                f"{m['tpr']:.3f} | {m['fpr']:.3f} | {m['youden_j']:.3f} |"
            )

    rep_dir = rdir / "report"
    rep_dir.mkdir(parents=True, exist_ok=True)
    (rep_dir / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    runs.append_step(rdir, runs.StepRecord(run_id, None, "report", None, t0, utc_now_iso(), "ok", ""))
    return config.EXIT_OK


def cmd_run(
    *,
    run_id: str | None,
    envs: Sequence[str],
    tools: Sequence[str],
    purpose: str,
    live: bool,
    wait_seconds: int,
    deps: RuntimeDeps,
) -> int:
    config.require_live(live, "run")
    if purpose not in ALL_PURPOSES:
        raise ContractError(f"Invalid --purpose {purpose!r}; expected one of {ALL_PURPOSES}")
    for e in envs:
        if e not in DEPLOY_ENVS:
            raise ContractError(f"Invalid env {e!r}; expected subset of {DEPLOY_ENVS}")
    _validate_tools(tools, deps.registry)

    reg = deps.deploy_region()
    sess = deps.session_factory(deps.deploy_profile, reg)
    acct, reg = config.require_account_and_region(sess, environ=deps.environ)
    config.require_budget_under_limit(sess, acct, environ=deps.environ)

    rid = run_id or runs.next_run_id(deps.results_dir)
    gt_entries = load_ground_truth(
        deps.repo_root / "benchmark" / "mappings" / "sadcloud_groundtruth.yaml",
        root=deps.repo_root,
        check_repo=False,
    )
    rdir, _ = _init_run_dir(
        deps=deps,
        run_id=rid,
        purpose=purpose,
        envs=envs,
        tools=tools,
        account_id=acct,
        region=reg,
        gt_entries=gt_entries,
    )

    runtime_tools = [t for t in tools if deps.registry[t].TRACK == "runtime"]
    if runtime_tools:
        cmd_baseline(run_id=rid, tools=runtime_tools, deps=deps, account_id=acct, region=reg)

    for env_name in envs:
        cmd_deploy(run_id=rid, env_name=env_name, live=live, deps=deps)
        cmd_verify(run_id=rid, env_name=env_name, deps=deps)

        t_w0 = utc_now_iso()
        if wait_seconds > 0:
            deps.sleep_fn(wait_seconds)
        runs.append_step(
            rdir,
            runs.StepRecord(rid, env_name, "wait", None, t_w0, utc_now_iso(), "ok", f"seconds={wait_seconds}"),
        )

        cmd_scan(run_id=rid, env_name=env_name, tools=tools, deps=deps)
        cmd_destroy(run_id=rid, env_name=env_name, live=live, deps=deps)
        cmd_cleanup(run_id=rid, env_name=env_name, deps=deps)

    if envs:
        cmd_score(run_id=rid, deps=deps)
        cmd_report(run_id=rid, deps=deps)

    return config.EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="bench", description="CloudSecBench CLI")
    sub = ap.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Run full CloudSecBench sequence")
    p_run.add_argument("--run-id")
    p_run.add_argument("--envs", default="")
    p_run.add_argument("--tools", required=True)
    p_run.add_argument("--purpose", required=True, choices=ALL_PURPOSES)
    p_run.add_argument("--live", action="store_true")
    p_run.add_argument("--wait-seconds", type=int, default=600)

    p_base = sub.add_parser("baseline", help="Scan empty account")
    p_base.add_argument("--run-id", required=True)
    p_base.add_argument("--tools", required=True)

    p_dep = sub.add_parser("deploy", help="Plan, apply, and index one env")
    p_dep.add_argument("--run-id", required=True)
    p_dep.add_argument("--env", required=True, choices=DEPLOY_ENVS)
    p_dep.add_argument("--live", action="store_true")

    p_ver = sub.add_parser("verify", help="Run independent verify() on one env")
    p_ver.add_argument("--run-id", required=True)
    p_ver.add_argument("--env", required=True, choices=DEPLOY_ENVS)

    p_scan = sub.add_parser("scan", help="Run tool adapters + normalize on one env")
    p_scan.add_argument("--run-id", required=True)
    p_scan.add_argument("--env", required=True, choices=DEPLOY_ENVS)
    p_scan.add_argument("--tools", required=True)

    p_des = sub.add_parser("destroy", help="Destroy one env")
    p_des.add_argument("--run-id", required=True)
    p_des.add_argument("--env", required=True, choices=DEPLOY_ENVS)
    p_des.add_argument("--live", action="store_true")

    p_cln = sub.add_parser("cleanup", help="Report-only leftover check")
    p_cln.add_argument("--run-id", required=True)
    p_cln.add_argument("--env", required=True, choices=DEPLOY_ENVS)

    p_scr = sub.add_parser("score", help="Score a completed run offline")
    p_scr.add_argument("--run-id", required=True)

    p_rep = sub.add_parser("report", help="Render run summary report offline")
    p_rep.add_argument("--run-id", required=True)

    return ap


def main(argv: Sequence[str] | None = None, *, deps: RuntimeDeps | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else config.EXIT_CONTRACT_ERROR
        return config.EXIT_OK if code == 0 else config.EXIT_CONTRACT_ERROR

    runtime_deps = deps or RuntimeDeps()
    try:
        if args.command == "run":
            return cmd_run(
                run_id=args.run_id,
                envs=_csv_list(args.envs),
                tools=_csv_list(args.tools),
                purpose=args.purpose,
                live=args.live,
                wait_seconds=args.wait_seconds,
                deps=runtime_deps,
            )
        if args.command == "baseline":
            return cmd_baseline(run_id=args.run_id, tools=_csv_list(args.tools), deps=runtime_deps)
        if args.command == "deploy":
            return cmd_deploy(run_id=args.run_id, env_name=args.env, live=args.live, deps=runtime_deps)
        if args.command == "verify":
            return cmd_verify(run_id=args.run_id, env_name=args.env, deps=runtime_deps)
        if args.command == "scan":
            return cmd_scan(run_id=args.run_id, env_name=args.env, tools=_csv_list(args.tools), deps=runtime_deps)
        if args.command == "destroy":
            return cmd_destroy(run_id=args.run_id, env_name=args.env, live=args.live, deps=runtime_deps)
        if args.command == "cleanup":
            return cmd_cleanup(run_id=args.run_id, env_name=args.env, deps=runtime_deps)
        if args.command == "score":
            return cmd_score(run_id=args.run_id, deps=runtime_deps)
        if args.command == "report":
            return cmd_report(run_id=args.run_id, deps=runtime_deps)
        raise ContractError(f"Unknown command: {args.command}")
    except HarnessError as exc:
        print(f"ERROR ({exc.exit_code}): {exc}", file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
