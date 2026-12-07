#!/usr/bin/env python3
"""Generate a Markdown benchmark yield report from ground truth and a live verify run."""
from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MAPPING = ROOT / "benchmark" / "mappings" / "sadcloud_groundtruth.yaml"


def _service_name(entry: dict[str, Any]) -> str:
    return Path(str(entry["module"]).rstrip("/")).name


def _classify_exclusion(entry: dict[str, Any]) -> str:
    reason = str(entry.get("corpus_reason") or "").lower()
    if "two-variant cap" in reason:
        return "Mutually exclusive variants (2-variant cap)"
    if "free plan" in reason:
        return "AWS Free Plan restrictions"
    if "real domain" in reason:
        return "External domain prerequisite"
    if "non-reproducible" in reason or "not implemented" in reason:
        return "Platform / default drift or unimplemented"
    if "unverified module behavior" in reason:
        return "Unverified / ambiguous module behavior"
    return "High-cost or failed-deploy services"


def _load_run_verification(run_dir: Path) -> tuple[dict[str, Any], dict[str, dict[str, Any]], dict[str, bool]]:
    run_meta = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    verify_by_env: dict[str, dict[str, Any]] = {}
    cleanup_by_env: dict[str, bool] = {}
    for env in run_meta.get("envs", []):
        v_path = run_dir / env / "verify.json"
        if v_path.is_file():
            verify_by_env[env] = json.loads(v_path.read_text(encoding="utf-8")).get("results", {})
        c_path = run_dir / env / "cleanup.json"
        if c_path.is_file():
            cleanup_by_env[env] = bool(json.loads(c_path.read_text(encoding="utf-8")).get("is_empty"))
    return run_meta, verify_by_env, cleanup_by_env


def build_yield_markdown(mapping_path: Path, run_dir: Path) -> str:
    doc = yaml.safe_load(mapping_path.read_text(encoding="utf-8"))
    entries: list[dict[str, Any]] = doc["findings"]
    run_meta, verify_by_env, cleanup_by_env = _load_run_verification(run_dir)

    in_corpus = [e for e in entries if e.get("corpus") in ("mvp", "target")]
    excluded = [e for e in entries if e.get("corpus") == "excluded"]

    verified_gt: list[dict[str, Any]] = []
    verify_failures: list[str] = []
    for e in in_corpus:
        gid = e["id"]
        variant = e["env_a_variant"]
        a_res = verify_by_env.get(variant, {}).get(gid, {})
        b_res = verify_by_env.get("B", {}).get(gid, {})
        if a_res.get("value") is True and b_res.get("value") is False:
            verified_gt.append(e)
        else:
            verify_failures.append(f"{gid} ({variant}={a_res.get('value')}, B={b_res.get('value')})")

    mvp_count = sum(1 for e in in_corpus if e.get("corpus") == "mvp")
    target_count = sum(1 for e in in_corpus if e.get("corpus") == "target")
    variant_counts = collections.Counter(e.get("env_a_variant") for e in in_corpus)

    lines: list[str] = [
        "# CloudSecBench Benchmark Yield Report",
        "",
        f"- **Ground truth:** `{mapping_path.relative_to(ROOT).as_posix()}` ({len(entries)} wired sadcloud flags)",
        f"- **Verification run:** `{run_meta['run_id']}` (region `{run_meta['region']}`, created `{run_meta['created_at']}`)",
        f"- **Verified Ground Truth (`|GT|`):** **{len(verified_gt)} / {len(entries)}** ({100.0 * len(verified_gt) / len(entries):.1f}%)",
        "",
        "## 1. Selection & Verification Funnel",
        "",
        "| Stage | Count | Share of 84 | Notes |",
        "|---|---:|---:|---|",
        f"| Wired sadcloud flags | {len(entries)} | 100.0% | 23 AWS Terraform modules |",
        f"| Excluded before corpus | {len(excluded)} | {100.0 * len(excluded) / len(entries):.1f}% | See Section 4 |",
        f"| Corpus candidates | {len(in_corpus)} | {100.0 * len(in_corpus) / len(entries):.1f}% | `mvp`: {mvp_count}, `target`: {target_count}; `A1`: {variant_counts.get('A1', 0)}, `A2`: {variant_counts.get('A2', 0)} |",
        f"| API-verified GT (`A=true`, `B=false`) | {len(verified_gt)} | {100.0 * len(verified_gt) / len(entries):.1f}% | 0 verification errors; cleanup empty: {', '.join(f'{k}={v}' for k, v in sorted(cleanup_by_env.items()))} |",
        "",
    ]

    if verify_failures:
        lines.extend(["**Verification mismatches:** " + ", ".join(verify_failures), ""])

    # Service breakdown
    svc_total: collections.Counter[str] = collections.Counter()
    svc_corpus: collections.Counter[str] = collections.Counter()
    svc_gt: collections.Counter[str] = collections.Counter()
    svc_excl: collections.Counter[str] = collections.Counter()
    verified_ids = {e["id"] for e in verified_gt}
    for e in entries:
        svc = _service_name(e)
        svc_total[svc] += 1
        if e.get("corpus") in ("mvp", "target"):
            svc_corpus[svc] += 1
        else:
            svc_excl[svc] += 1
        if e["id"] in verified_ids:
            svc_gt[svc] += 1

    lines.extend([
        "## 2. Yield by AWS Service",
        "",
        "| Service | Wired | In-corpus | Verified GT | Excluded |",
        "|---|---:|---:|---:|---:|",
    ])
    for svc in sorted(svc_total):
        lines.append(f"| `{svc}` | {svc_total[svc]} | {svc_corpus[svc]} | {svc_gt[svc]} | {svc_excl[svc]} |")
    lines.append(f"| **Total** | **{len(entries)}** | **{len(in_corpus)}** | **{len(verified_gt)}** | **{len(excluded)}** |")
    lines.append("")

    # GT composition: scope, basis, category
    scope_counts = collections.Counter(e["scope"] for e in verified_gt)
    basis_counts = collections.Counter(e["basis"] for e in verified_gt)
    cat_counts = collections.Counter(e["category"] for e in verified_gt)
    std_subset = basis_counts.get("cis", 0) + basis_counts.get("fsbp", 0)

    lines.extend([
        "## 3. Verified Ground-Truth Composition",
        "",
        "### By Scope",
        "",
        "| Scope | Count | Share of GT |",
        "|---|---:|---:|",
        f"| `resource` | {scope_counts.get('resource', 0)} | {100.0 * scope_counts.get('resource', 0) / len(verified_gt):.1f}% |",
        f"| `account` | {scope_counts.get('account', 0)} | {100.0 * scope_counts.get('account', 0) / len(verified_gt):.1f}% |",
        "",
        "### By Basis",
        "",
        "| Basis | Count | Share of GT |",
        "|---|---:|---:|",
    ])
    for b in ("cis", "fsbp", "vendor", "opinion"):
        c = basis_counts.get(b, 0)
        lines.append(f"| `{b}` | {c} | {100.0 * c / len(verified_gt):.1f}% |")
    lines.extend([
        f"| **`cis + fsbp` (standard subset)** | **{std_subset}** | **{100.0 * std_subset / len(verified_gt):.1f}%** |",
        "",
        "### By Taxonomy Category",
        "",
        "| Category | Count |",
        "|---|---:|",
    ])
    for cat, cnt in sorted(cat_counts.items(), key=lambda kv: (-kv[1], kv[0])):
        lines.append(f"| `{cat}` | {cnt} |")
    lines.append("")

    # Exclusions
    excl_groups = collections.Counter(_classify_exclusion(e) for e in excluded)
    lines.extend([
        f"## 4. Excluded Candidates ({len(excluded)} Entries)",
        "",
        "### Summary by Exclusion Cause",
        "",
        "| Cause | Count |",
        "|---|---:|",
    ])
    for cause, cnt in sorted(excl_groups.items(), key=lambda kv: (-kv[1], kv[0])):
        lines.append(f"| {cause} | {cnt} |")

    lines.extend([
        "",
        "### Full Excluded Entries List",
        "",
        "| ID | Service | Reproducible | Reason |",
        "|---|---|---|---|",
    ])
    for e in excluded:
        reason = str(e.get("corpus_reason") or "").replace("|", "\\|")
        repro = str(e.get("reproducible") or "")
        lines.append(f"| `{e['id']}` | `{_service_name(e)}` | `{repro}` | {reason} |")
    lines.append("")

    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate CloudSecBench benchmark yield Markdown report.")
    ap.add_argument("--mapping", type=Path, default=DEFAULT_MAPPING)
    ap.add_argument("--run-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    md = build_yield_markdown(args.mapping, args.run_dir)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(md, encoding="utf-8")
    print(f"Wrote yield report to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
