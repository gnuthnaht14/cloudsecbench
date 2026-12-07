"""Pure offline scoring engine for CloudSecBench runs."""
from __future__ import annotations

import csv
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from benchmark.verify import VerifyReport
from harness.adapters.base import Finding, ToolError
from harness.config import A_ENVS, TRACKS, ContractError, utc_now_iso, write_json
from harness.gt import CapabilityMatrix, GTEntry
from harness.resource_index import ResourceIndex

METRICS_SCHEMA = "cloudsecbench.metrics/1"
STABILITY_SCHEMA = "cloudsecbench.stability/1"
WILSON_Z_95 = 1.959964

PAIRWISE_CSV_COLUMNS = (
    "track",
    "tool_a",
    "tool_b",
    "n",
    "only_a",
    "only_b",
    "p_value",
)

ADJUDICATION_CASES = frozenset(
    {"ambiguous_match", "mapping_error", "benchmark_failed", "extra_finding", "other"}
)
ADJUDICATION_DECISIONS = frozenset(
    {"count", "ignore", "exclude_entry", "fix_capability"}
)

OUTCOMES_CSV_COLUMNS = (
    "run_id",
    "track",
    "tool",
    "gt_id",
    "scope",
    "category",
    "basis",
    "in_gt",
    "excluded_reason",
    "na",
    "checkable",
    "outcome_a",
    "outcome_b",
    "miss_label",
    "evidence_a",
    "evidence_b",
)

EXTRA_FINDINGS_CSV_COLUMNS = (
    "run_id",
    "track",
    "tool",
    "env",
    "rule_id",
    "resource_arn",
    "resource_id",
    "tf_address",
    "raw_ref",
    "owning_gt_ids",
)

_PRECISION_F1_CAVEAT = (
    "Computed against synthetic ENV A:ENV B ratio; interpret together with TPR/FPR/J."
)


@dataclass(frozen=True)
class AdjudicationRow:
    """Single adjudication.csv row."""

    run_id: str
    track: str
    tool: str
    gt_id: str
    finding_ref: str
    case: str
    decision: str
    reason: str
    decided_on: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AdjudicationRow:
        for req in ("run_id", "gt_id", "case", "decision", "reason", "decided_on"):
            val = data.get(req)
            if not isinstance(val, str) or not val.strip():
                raise ContractError(f"AdjudicationRow missing or invalid {req}={val!r}")
        case = data["case"]
        if case not in ADJUDICATION_CASES:
            raise ContractError(f"AdjudicationRow invalid case={case!r}")
        decision = data["decision"]
        if decision not in ADJUDICATION_DECISIONS:
            raise ContractError(f"AdjudicationRow invalid decision={decision!r}")
        track = data.get("track") or ""
        if track and track not in TRACKS:
            raise ContractError(f"AdjudicationRow invalid track={track!r}")
        return cls(
            run_id=data["run_id"],
            track=track,
            tool=data.get("tool") or "",
            gt_id=data["gt_id"],
            finding_ref=data.get("finding_ref") or "",
            case=case,
            decision=decision,
            reason=data["reason"],
            decided_on=data["decided_on"],
        )


def load_adjudications_csv(path: Path | str) -> list[AdjudicationRow]:
    """Load and validate adjudication.csv."""
    p = Path(path)
    try:
        with p.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            return [AdjudicationRow.from_dict(dict(row)) for row in reader]
    except OSError as exc:
        raise ContractError(f"Failed to read adjudication file {p}: {exc}") from exc


@dataclass(frozen=True)
class ToolRunInputs:
    """Normalized inputs for one (track, tool) within a run."""

    tool: str
    track: str
    capability: CapabilityMatrix
    findings_by_env: dict[str, list[Finding]]
    errors_by_env: dict[str, list[ToolError]]
    baseline_findings: list[Finding] | None = None


@dataclass(frozen=True)
class OutcomeRow:
    """Single row of outcomes.csv."""

    run_id: str
    track: str
    tool: str
    gt_id: str
    scope: str
    category: str
    basis: str
    in_gt: bool
    excluded_reason: str
    na: bool
    checkable: bool
    outcome_a: str
    outcome_b: str
    miss_label: str
    evidence_a: str
    evidence_b: str

    def to_csv_row(self) -> dict[str, str]:
        return {
            "run_id": self.run_id,
            "track": self.track,
            "tool": self.tool,
            "gt_id": self.gt_id,
            "scope": self.scope,
            "category": self.category,
            "basis": self.basis,
            "in_gt": "true" if self.in_gt else "false",
            "excluded_reason": self.excluded_reason,
            "na": "true" if self.na else "false",
            "checkable": "true" if self.checkable else "false",
            "outcome_a": self.outcome_a,
            "outcome_b": self.outcome_b,
            "miss_label": self.miss_label,
            "evidence_a": self.evidence_a,
            "evidence_b": self.evidence_b,
        }


@dataclass(frozen=True)
class ExtraFindingRow:
    """Single row of extra_findings.csv."""

    run_id: str
    track: str
    tool: str
    env: str
    rule_id: str
    resource_arn: str
    resource_id: str
    tf_address: str
    raw_ref: str
    owning_gt_ids: str

    def to_csv_row(self) -> dict[str, str]:
        return {
            "run_id": self.run_id,
            "track": self.track,
            "tool": self.tool,
            "env": self.env,
            "rule_id": self.rule_id,
            "resource_arn": self.resource_arn,
            "resource_id": self.resource_id,
            "tf_address": self.tf_address,
            "raw_ref": self.raw_ref,
            "owning_gt_ids": self.owning_gt_ids,
        }


@dataclass(frozen=True)
class PairwiseRow:
    """Single row of pairwise.csv (exact McNemar)."""

    track: str
    tool_a: str
    tool_b: str
    n: int
    only_a: int
    only_b: int
    p_value: float

    def to_csv_row(self) -> dict[str, str]:
        return {
            "track": self.track,
            "tool_a": self.tool_a,
            "tool_b": self.tool_b,
            "n": str(self.n),
            "only_a": str(self.only_a),
            "only_b": str(self.only_b),
            "p_value": f"{self.p_value:.12g}",
        }


@dataclass(frozen=True)
class ScoreResult:
    """Complete scoring output for a run."""

    run_id: str
    outcomes: tuple[OutcomeRow, ...]
    metrics: dict[str, Any]
    extra_findings: tuple[ExtraFindingRow, ...]
    warnings: tuple[str, ...]
    pairwise: tuple[PairwiseRow, ...] = ()


def wilson_ci95(tp: int, n: int, z: float = WILSON_Z_95) -> list[float] | None:
    """Compute Wilson 95% score interval for tp/n, clamped to [0.0, 1.0]."""
    if n <= 0:
        return None
    p = tp / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt(p * (1.0 - p) / n + z2 / (4.0 * n * n))) / denom
    lo = max(0.0, center - half)
    hi = min(1.0, center + half)
    return [round(lo, 6), round(hi, 6)]


def exact_mcnemar_p(only_a: int, only_b: int) -> float:
    """Exact two-sided binomial McNemar p-value (p=1.0 when b+c == 0)."""
    n = only_a + only_b
    if n <= 0:
        return 1.0
    k_max = min(only_a, only_b)
    tail = sum(math.comb(n, k) for k in range(k_max + 1)) / (2**n)
    return min(1.0, 2.0 * tail)


def jaccard_index(set_a: set[str], set_b: set[str]) -> float:
    """Jaccard similarity |A & B| / |A | B|, returning 1.0 when both sets are empty."""
    if not set_a and not set_b:
        return 1.0
    return len(set_a & set_b) / len(set_a | set_b)


def _validate_inputs(
    *,
    run_id: str,
    gt_entries: dict[str, GTEntry],
    resource_indices: dict[str, ResourceIndex],
    verify_reports: dict[str, VerifyReport],
    tool_inputs: list[ToolRunInputs],
    adjudications: list[AdjudicationRow],
) -> tuple[str, ...]:
    """S1 + S2: validate contracts and build candidate -> A_env mapping."""
    if "B" not in resource_indices or "B" not in verify_reports:
        raise ContractError("Scoring requires ENV 'B' in both resource_indices and verify_reports")
    present_a = [env for env in A_ENVS if env in resource_indices]
    if not present_a:
        raise ContractError("Scoring requires at least one ENV A ('A1' or 'A2') resource index")

    for env, idx in resource_indices.items():
        if idx.run_id != run_id or idx.env != env:
            raise ContractError(
                f"ResourceIndex env={env!r} mismatch: run_id={idx.run_id!r}, index.env={idx.env!r}"
            )
        for gid in idx.entries:
            if gid not in gt_entries:
                raise ContractError(f"ResourceIndex ({env}) references unknown GT id {gid!r}")
        if env not in verify_reports:
            raise ContractError(f"Missing verify_report for env {env!r}")

    for env, vr in verify_reports.items():
        if vr.run_id != run_id or vr.env != env:
            raise ContractError(
                f"VerifyReport env={env!r} mismatch: run_id={vr.run_id!r}, report.env={vr.env!r}"
            )
        for gid in vr.results:
            if gid not in gt_entries:
                raise ContractError(f"VerifyReport ({env}) references unknown GT id {gid!r}")

    for ti in tool_inputs:
        if ti.track not in TRACKS:
            raise ContractError(f"Tool {ti.tool!r} has invalid track {ti.track!r}")
        if ti.tool != ti.capability.tool:
            raise ContractError(
                f"Tool name mismatch: adapter {ti.tool!r} != capability {ti.capability.tool!r}"
            )
        if ti.track != ti.capability.track:
            raise ContractError(
                f"Tool track mismatch: {ti.track!r} != capability {ti.capability.track!r}"
            )
        for gid in ti.capability.checkable_ids():
            if gid not in gt_entries:
                raise ContractError(f"Capability {ti.tool!r} references unknown GT id {gid!r}")
        for env, flist in ti.findings_by_env.items():
            for f in flist:
                if f.run_id != run_id or f.tool != ti.tool or f.env != env:
                    raise ContractError(
                        f"Finding mismatch: {f.raw_ref!r} ({f.run_id}/{f.env}/{f.tool})"
                    )
        if ti.baseline_findings is not None:
            for f in ti.baseline_findings:
                if f.run_id != run_id or f.tool != ti.tool or f.env != "baseline":
                    raise ContractError(
                        f"Baseline finding mismatch: {f.raw_ref!r} ({f.run_id}/{f.env}/{f.tool})"
                    )
        for env, elist in ti.errors_by_env.items():
            for e in elist:
                if e.run_id != run_id or e.tool != ti.tool or e.env != env:
                    raise ContractError(
                        f"ToolError mismatch: {e.raw_ref!r} ({e.run_id}/{e.env}/{e.tool})"
                    )

    for adj in adjudications:
        if adj.gt_id not in gt_entries:
            raise ContractError(f"Adjudication references unknown GT id {adj.gt_id!r}")

    return tuple(present_a)


def _filter_findings_s5(
    findings: Iterable[Finding],
    *,
    track: str,
    account_id: str,
    region: str,
) -> tuple[list[Finding], dict[str, int]]:
    kept: list[Finding] = []
    dropped = {"non_fail": 0, "wrong_account": 0, "wrong_region": 0}
    allowed_regions = {region, "global"}
    for f in findings:
        if f.status != "FAIL":
            dropped["non_fail"] += 1
            continue
        if track == "runtime":
            if f.account_id != account_id:
                dropped["wrong_account"] += 1
                continue
            if f.region not in allowed_regions:
                dropped["wrong_region"] += 1
                continue
        kept.append(f)
    return kept, dropped


def _compute_rate_metrics(
    *,
    gt: int,
    na: int,
    checkable: int,
    tp: int,
    fn: int,
    fp: int,
    tn: int,
    miss_labels: dict[str, int],
) -> dict[str, Any]:
    coverage = (checkable / gt) if gt > 0 else 0.0
    recall_app = (tp / checkable) if checkable > 0 else 0.0
    tpr = (tp / gt) if gt > 0 else 0.0
    fpr = (fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    youden_j = tpr - fpr
    precision = (tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    f1 = (2 * precision * tpr / (precision + tpr)) if (precision + tpr) > 0 else 0.0

    if gt > 0 and checkable > 0:
        assert abs(tpr - (coverage * recall_app)) < 1e-12, (
            f"TPR invariant violated: {tpr} != {coverage} * {recall_app}"
        )

    return {
        "gt": gt,
        "na": na,
        "checkable": checkable,
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "miss_labels": dict(miss_labels),
        "coverage": coverage,
        "recall_app": recall_app,
        "tpr": tpr,
        "tpr_ci95": wilson_ci95(tp, gt),
        "fpr": fpr,
        "youden_j": youden_j,
        "precision": precision,
        "f1": f1,
        "precision_f1_note": _PRECISION_F1_CAVEAT,
    }


def _compute_macro_by_category(by_cat: dict[str, dict[str, Any]]) -> dict[str, Any]:
    active = [m for m in by_cat.values() if m["gt"] > 0]
    if not active:
        return {
            "categories": 0,
            "coverage": 0.0,
            "recall_app": 0.0,
            "tpr": 0.0,
            "fpr": 0.0,
            "youden_j": 0.0,
        }
    k = len(active)
    fpr_cats = [m for m in active if (m["fp"] + m["tn"]) > 0]
    return {
        "categories": k,
        "coverage": sum(m["coverage"] for m in active) / k,
        "recall_app": sum(m["recall_app"] for m in active) / k,
        "tpr": sum(m["tpr"] for m in active) / k,
        "fpr": (sum(m["fpr"] for m in fpr_cats) / len(fpr_cats)) if fpr_cats else 0.0,
        "youden_j": sum(m["youden_j"] for m in active) / k,
    }


def _aggregate_subset(rows: list[OutcomeRow]) -> dict[str, Any]:
    in_gt_rows = [r for r in rows if r.in_gt]
    na_count = sum(1 for r in in_gt_rows if r.na)
    active_rows = [r for r in in_gt_rows if not r.na]
    gt_count = len(active_rows)
    checkable_count = sum(1 for r in active_rows if r.checkable)
    tp = sum(1 for r in active_rows if r.outcome_a == "TP")
    fn = sum(1 for r in active_rows if r.outcome_a == "FN")
    fp = sum(1 for r in active_rows if r.outcome_b == "FP")
    tn = sum(1 for r in active_rows if r.outcome_b == "TN")
    miss_labels = {
        "no_rule": sum(1 for r in active_rows if r.miss_label == "no_rule"),
        "tool_error": sum(1 for r in active_rows if r.miss_label == "tool_error"),
        "rule_missed": sum(1 for r in active_rows if r.miss_label == "rule_missed"),
    }
    return _compute_rate_metrics(
        gt=gt_count,
        na=na_count,
        checkable=checkable_count,
        tp=tp,
        fn=fn,
        fp=fp,
        tn=tn,
        miss_labels=miss_labels,
    )


def score_run(
    *,
    run_id: str,
    account_id: str,
    region: str,
    gt_entries: dict[str, GTEntry],
    resource_indices: dict[str, ResourceIndex],
    verify_reports: dict[str, VerifyReport],
    tool_inputs: list[ToolRunInputs],
    adjudications: list[AdjudicationRow] | None = None,
) -> ScoreResult:
    """Score all tools in a run from saved verification, baseline, and scan artifacts."""
    adj_list = adjudications or []
    present_a = _validate_inputs(
        run_id=run_id,
        gt_entries=gt_entries,
        resource_indices=resource_indices,
        verify_reports=verify_reports,
        tool_inputs=tool_inputs,
        adjudications=adj_list,
    )

    # S2: candidates -> A_env mapping
    candidate_env: dict[str, str] = {}
    for a_env in present_a:
        for gid in resource_indices[a_env].entries:
            if gid in candidate_env:
                raise ContractError(f"GT id {gid!r} enabled in multiple A envs ({candidate_env[gid]}, {a_env})")
            gt = gt_entries[gid]
            if gt.env_a_variant and gt.env_a_variant != a_env:
                raise ContractError(
                    f"GT id {gid!r} deployed in {a_env!r} but ground-truth env_a_variant is {gt.env_a_variant!r}"
                )
            candidate_env[gid] = a_env

    b_index = resource_indices["B"]
    vr_b = verify_reports["B"]
    for gid, a_env in candidate_env.items():
        if gid not in verify_reports[a_env].results:
            raise ContractError(f"Candidate {gid!r} missing from verify_report[{a_env!r}]")
        if gid not in vr_b.results:
            raise ContractError(f"Candidate {gid!r} missing from verify_report['B']")
        if gid not in b_index.entries:
            raise ContractError(f"Candidate {gid!r} missing from resource_index['B']")

    # S3: per-run ground truth
    run_adjs = [a for a in adj_list if a.run_id == run_id]
    excluded_by_adj = {
        a.gt_id for a in run_adjs if a.decision == "exclude_entry"
    }

    in_gt_map: dict[str, bool] = {}
    excluded_reason_map: dict[str, str] = {}
    unadjudicated_errors: list[str] = []
    yield_excluded: list[dict[str, str]] = []

    for gid in sorted(candidate_env):
        a_env = candidate_env[gid]
        va = verify_reports[a_env].results[gid]
        vb = vr_b.results[gid]

        if gid in excluded_by_adj:
            in_gt_map[gid] = False
            excluded_reason_map[gid] = "adjudicated"
            yield_excluded.append({"gt_id": gid, "reason": "adjudicated", "status": "benchmark_failed"})
        elif va.value is None or vb.value is None:
            unadjudicated_errors.append(
                f"{gid} ({a_env}.value={va.value!r}, B.value={vb.value!r})"
            )
        elif va.value is False:
            in_gt_map[gid] = False
            excluded_reason_map[gid] = "verify_a_false"
            yield_excluded.append({"gt_id": gid, "reason": "verify_a_false", "status": "excluded"})
        elif vb.value is True:
            in_gt_map[gid] = False
            excluded_reason_map[gid] = "verify_b_true"
            yield_excluded.append({"gt_id": gid, "reason": "verify_b_true", "status": "excluded"})
        else:
            in_gt_map[gid] = True
            excluded_reason_map[gid] = ""

    if unadjudicated_errors:
        raise ContractError(
            "Unadjudicated verify errors block scoring (exit 2): "
            + "; ".join(unadjudicated_errors)
        )

    gt_set = {gid for gid, ok in in_gt_map.items() if ok}

    all_outcomes: list[OutcomeRow] = []
    all_extra: list[ExtraFindingRow] = []
    warnings: list[str] = []
    tracks_metrics: dict[str, dict[str, Any]] = {}

    for ti in tool_inputs:
        checkable_all = ti.capability.checkable_ids()

        # S4: N/A set for this tool
        na_set: set[str] = set()
        if ti.track == "iac":
            for gid in gt_set:
                gt = gt_entries[gid]
                if gt.resource is None or gt.resource.tf_address is None:
                    na_set.add(gid)
        elif ti.tool == "securityhub" and "config.config_recorder_not_configured" in gt_set:
            na_set.add("config.config_recorder_not_configured")

        gt_t = gt_set - na_set
        checkable_gt_t = gt_t & checkable_all

        # S5: filter findings in A envs and B
        dropped_total = {"non_fail": 0, "wrong_account": 0, "wrong_region": 0}
        filtered_by_env: dict[str, list[Finding]] = {}
        for env in (*present_a, "B"):
            kept, dropped = _filter_findings_s5(
                ti.findings_by_env.get(env, []),
                track=ti.track,
                account_id=account_id,
                region=region,
            )
            filtered_by_env[env] = kept
            for k, v in dropped.items():
                dropped_total[k] += v

        # S6: adjudication overrides for this (run_id, track, tool)
        tool_adjs = [
            a
            for a in run_adjs
            if (not a.track or a.track == ti.track) and (not a.tool or a.tool == ti.tool)
        ]
        ignored_refs = {a.finding_ref for a in tool_adjs if a.decision == "ignore" and a.finding_ref}
        forced_count: dict[str, set[str]] = {}
        for a in tool_adjs:
            if a.decision == "count" and a.finding_ref:
                forced_count.setdefault(a.finding_ref, set()).add(a.gt_id)

        for env in list(filtered_by_env):
            filtered_by_env[env] = [
                f for f in filtered_by_env[env] if f.raw_ref not in ignored_refs
            ]

        # S7: baseline signatures (resource scope only)
        baseline_arns_by_rule: dict[str, set[str]] = {}
        baseline_ids_by_rule: dict[str, set[str]] = {}
        if ti.track == "runtime":
            if ti.baseline_findings is None:
                warnings.append(
                    f"{ti.tool}: missing baseline findings; skipped S7 baseline subtraction"
                )
            else:
                base_kept, _ = _filter_findings_s5(
                    ti.baseline_findings,
                    track=ti.track,
                    account_id=account_id,
                    region=region,
                )
                for bf in base_kept:
                    if bf.resource_arn:
                        baseline_arns_by_rule.setdefault(bf.rule_id, set()).add(bf.resource_arn)
                    if bf.resource_id:
                        baseline_ids_by_rule.setdefault(bf.rule_id, set()).add(bf.resource_id)

        def _in_baseline(f: Finding) -> bool:
            if f.raw_ref in forced_count:
                return False
            arns = baseline_arns_by_rule.get(f.rule_id, set())
            ids = baseline_ids_by_rule.get(f.rule_id, set())
            return bool(
                (f.resource_arn and f.resource_arn in arns)
                or (f.resource_id and f.resource_id in ids)
            )

        tool_rows: list[OutcomeRow] = []

        for gid in sorted(candidate_env):
            gt = gt_entries[gid]
            a_env = candidate_env[gid]
            in_gt = in_gt_map[gid]
            excluded_reason = excluded_reason_map[gid]
            is_na = gid in na_set
            is_checkable = gid in checkable_all

            if not in_gt or is_na:
                tool_rows.append(
                    OutcomeRow(
                        run_id=run_id,
                        track=ti.track,
                        tool=ti.tool,
                        gt_id=gid,
                        scope=gt.scope,
                        category=gt.category,
                        basis=gt.basis,
                        in_gt=in_gt,
                        excluded_reason=excluded_reason,
                        na=is_na,
                        checkable=is_checkable,
                        outcome_a="",
                        outcome_b="",
                        miss_label="",
                        evidence_a="",
                        evidence_b="",
                    )
                )
                continue

            # S8: Match A -> TP / FN
            a_findings = filtered_by_env.get(a_env, [])
            idx_a_entry = resource_indices[a_env].entries[gid]
            matches_a: list[Finding] = []
            for f in a_findings:
                forced = gid in forced_count.get(f.raw_ref, set())
                mapped = gid in ti.capability.gt_ids_for_rule(f.rule_id)
                if ti.track == "runtime":
                    if gt.scope == "resource":
                        if _in_baseline(f):
                            continue
                        res_match = any(
                            rec.matches_finding(f.resource_arn, f.resource_id)
                            for rec in idx_a_entry.resources
                        )
                        if forced or (mapped and res_match):
                            matches_a.append(f)
                    else:
                        # Account scope: NEVER subtract baseline
                        if forced or mapped:
                            matches_a.append(f)
                else:
                    target_addr = gt.resource.tf_address if gt.resource else None
                    if forced or (mapped and target_addr is not None and f.tf_address == target_addr):
                        matches_a.append(f)

            if matches_a:
                outcome_a = "TP"
                evidence_a = ";".join(sorted({f.raw_ref for f in matches_a}))
                miss_label = ""
            else:
                outcome_a = "FN"
                evidence_a = ""
                # S10: precedence no_rule > tool_error > rule_missed
                if gid not in checkable_gt_t:
                    miss_label = "no_rule"
                else:
                    gt_service = gt.service
                    env_errors = ti.errors_by_env.get(a_env, [])
                    has_service_err = any(
                        e.service == "*" or (gt_service is not None and e.service == gt_service)
                        for e in env_errors
                    )
                    miss_label = "tool_error" if has_service_err else "rule_missed"

            # S9: Match B -> FP / TN over GT_t & Checkable
            if gid not in checkable_gt_t:
                outcome_b = ""
                evidence_b = ""
            else:
                b_findings = filtered_by_env.get("B", [])
                idx_b_entry = b_index.entries[gid]
                matches_b: list[Finding] = []
                for f in b_findings:
                    forced = gid in forced_count.get(f.raw_ref, set())
                    mapped = gid in ti.capability.gt_ids_for_rule(f.rule_id)
                    if ti.track == "runtime":
                        if gt.scope == "resource":
                            res_match = any(
                                rec.matches_finding(f.resource_arn, f.resource_id)
                                for rec in idx_b_entry.resources
                            )
                            if forced or (mapped and res_match):
                                matches_b.append(f)
                        else:
                            if forced or mapped:
                                matches_b.append(f)
                    else:
                        if forced or (mapped and gt.twin is not None and f.tf_address == gt.twin):
                            matches_b.append(f)

                if matches_b:
                    outcome_b = "FP"
                    evidence_b = ";".join(sorted({f.raw_ref for f in matches_b}))
                else:
                    outcome_b = "TN"
                    evidence_b = ""

            tool_rows.append(
                OutcomeRow(
                    run_id=run_id,
                    track=ti.track,
                    tool=ti.tool,
                    gt_id=gid,
                    scope=gt.scope,
                    category=gt.category,
                    basis=gt.basis,
                    in_gt=True,
                    excluded_reason="",
                    na=False,
                    checkable=is_checkable,
                    outcome_a=outcome_a,
                    outcome_b=outcome_b,
                    miss_label=miss_label,
                    evidence_a=evidence_a,
                    evidence_b=evidence_b,
                )
            )

        all_outcomes.extend(tool_rows)

        # Extra findings on indexed ENV A resources
        for a_env in present_a:
            idx_a = resource_indices[a_env]
            for f in filtered_by_env.get(a_env, []):
                if ti.track == "runtime" and _in_baseline(f):
                    continue
                owning_ids: list[str] = []
                for gid, idx_entry in idx_a.entries.items():
                    if ti.track == "runtime":
                        if any(
                            rec.matches_finding(f.resource_arn, f.resource_id)
                            for rec in idx_entry.resources
                        ):
                            owning_ids.append(gid)
                    else:
                        if any(rec.tf_address == f.tf_address for rec in idx_entry.resources):
                            owning_ids.append(gid)
                if not owning_ids:
                    continue
                mapped_ids = set(ti.capability.gt_ids_for_rule(f.rule_id)) | forced_count.get(
                    f.raw_ref, set()
                )
                if any(gid in mapped_ids for gid in owning_ids):
                    continue
                all_extra.append(
                    ExtraFindingRow(
                        run_id=run_id,
                        track=ti.track,
                        tool=ti.tool,
                        env=a_env,
                        rule_id=f.rule_id,
                        resource_arn=f.resource_arn or "",
                        resource_id=f.resource_id or "",
                        tf_address=f.tf_address or "",
                        raw_ref=f.raw_ref,
                        owning_gt_ids=";".join(sorted(owning_ids)),
                    )
                )

        # S12: Tool metrics (micro, by_category, subset_cis_fsbp)
        overall = _aggregate_subset(tool_rows)
        assert sum(overall["miss_labels"].values()) == overall["fn"]

        by_cat: dict[str, dict[str, Any]] = {}
        categories = sorted({r.category for r in tool_rows if r.in_gt and not r.na})
        for cat in categories:
            by_cat[cat] = _aggregate_subset([r for r in tool_rows if r.category == cat])

        cis_fsbp_rows = [r for r in tool_rows if r.basis in ("cis", "fsbp")]
        subset_cis_fsbp = _aggregate_subset(cis_fsbp_rows)

        overall["dropped_findings"] = dropped_total
        overall["by_category"] = by_cat
        overall["macro_by_category"] = _compute_macro_by_category(by_cat)
        overall["subset_cis_fsbp"] = subset_cis_fsbp

        tracks_metrics.setdefault(ti.track, {})[ti.tool] = overall

    # Pairwise exact McNemar and per-track union / unique summary
    outcomes_by_track_tool: dict[str, dict[str, dict[str, OutcomeRow]]] = {}
    for row in all_outcomes:
        if row.in_gt and not row.na:
            outcomes_by_track_tool.setdefault(row.track, {}).setdefault(row.tool, {})[row.gt_id] = row

    pairwise_rows: list[PairwiseRow] = []
    track_summaries: dict[str, dict[str, Any]] = {}
    for track in sorted(outcomes_by_track_tool):
        by_tool = outcomes_by_track_tool[track]
        tools_sorted = sorted(by_tool)
        for i, tool_a in enumerate(tools_sorted):
            for tool_b in tools_sorted[i + 1 :]:
                common_ids = sorted(set(by_tool[tool_a]) & set(by_tool[tool_b]))
                only_a = sum(
                    1
                    for gid in common_ids
                    if by_tool[tool_a][gid].outcome_a == "TP" and by_tool[tool_b][gid].outcome_a == "FN"
                )
                only_b = sum(
                    1
                    for gid in common_ids
                    if by_tool[tool_a][gid].outcome_a == "FN" and by_tool[tool_b][gid].outcome_a == "TP"
                )
                pairwise_rows.append(
                    PairwiseRow(
                        track=track,
                        tool_a=tool_a,
                        tool_b=tool_b,
                        n=len(common_ids),
                        only_a=only_a,
                        only_b=only_b,
                        p_value=exact_mcnemar_p(only_a, only_b),
                    )
                )

        all_track_ids = sorted({gid for tmap in by_tool.values() for gid in tmap})
        tp_sets = {
            t: {gid for gid, r in by_tool[t].items() if r.outcome_a == "TP"}
            for t in tools_sorted
        }
        union_tp = sorted({gid for s in tp_sets.values() for gid in s})
        missed_by_all = [gid for gid in all_track_ids if gid not in union_tp]
        unique_tp: dict[str, list[str]] = {}
        for t in tools_sorted:
            if len(tools_sorted) < 2:
                unique_tp[t] = []
            else:
                others_tp = {gid for ot, s in tp_sets.items() if ot != t for gid in s}
                unique_tp[t] = sorted(tp_sets[t] - others_tp)
        track_summaries[track] = {
            "tools": tools_sorted,
            "gt_ids": all_track_ids,
            "union_tp": union_tp,
            "union_tpr": (len(union_tp) / len(all_track_ids)) if all_track_ids else 0.0,
            "missed_by_all": missed_by_all,
            "unique_tp": unique_tp,
        }

    metrics_doc = {
        "schema": METRICS_SCHEMA,
        "run_id": run_id,
        "yield": {
            "candidates": len(candidate_env),
            "included": len(gt_set),
            "excluded": yield_excluded,
        },
        "warnings": warnings,
        "tracks": tracks_metrics,
        "track_summaries": track_summaries,
    }

    return ScoreResult(
        run_id=run_id,
        outcomes=tuple(all_outcomes),
        metrics=metrics_doc,
        extra_findings=tuple(all_extra),
        warnings=tuple(warnings),
        pairwise=tuple(pairwise_rows),
    )


def write_score_outputs(scores_dir: Path | str, result: ScoreResult) -> None:
    """Write outcomes.csv, metrics.json, pairwise.csv, and extra_findings.csv."""
    out_dir = Path(scores_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    with (out_dir / "outcomes.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(OUTCOMES_CSV_COLUMNS))
        writer.writeheader()
        for row in result.outcomes:
            writer.writerow(row.to_csv_row())

    write_json(out_dir / "metrics.json", result.metrics)

    with (out_dir / "pairwise.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(PAIRWISE_CSV_COLUMNS))
        writer.writeheader()
        for row in result.pairwise:
            writer.writerow(row.to_csv_row())

    with (out_dir / "extra_findings.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(EXTRA_FINDINGS_CSV_COLUMNS))
        writer.writeheader()
        for row in result.extra_findings:
            writer.writerow(row.to_csv_row())


def compute_stability(results_dir: Path | str) -> dict[str, Any]:
    """Compute cross-run Jaccard stability across runs sharing each purpose."""
    root = Path(results_dir)
    runs_by_purpose: dict[str, dict[str, dict[tuple[str, str], dict[str, Any]]]] = {}

    if root.is_dir():
        for child in sorted(root.iterdir()):
            if not child.is_dir():
                continue
            run_json = child / "run.json"
            outcomes_csv = child / "scores" / "outcomes.csv"
            if not run_json.is_file() or not outcomes_csv.is_file():
                continue
            try:
                meta = json.loads(run_json.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ContractError(f"Failed to read {run_json}: {exc}") from exc
            purpose = meta.get("purpose")
            run_id = meta.get("run_id") or child.name
            if not isinstance(purpose, str) or not purpose:
                continue

            per_run: dict[tuple[str, str], dict[str, Any]] = {}
            with outcomes_csv.open("r", encoding="utf-8", newline="") as fh:
                for row in csv.DictReader(fh):
                    if row.get("in_gt") != "true" or row.get("na") == "true":
                        continue
                    key = (row["track"], row["tool"])
                    bucket = per_run.setdefault(
                        key,
                        {"tp": set(), "fp": set(), "outcome_a": {}, "outcome_b": {}},
                    )
                    gid = row["gt_id"]
                    oa = row.get("outcome_a", "")
                    ob = row.get("outcome_b", "")
                    bucket["outcome_a"][gid] = oa
                    if oa == "TP":
                        bucket["tp"].add(gid)
                    if ob:
                        bucket["outcome_b"][gid] = ob
                    if ob == "FP":
                        bucket["fp"].add(gid)

            runs_by_purpose.setdefault(purpose, {})[run_id] = per_run

    purposes_doc: dict[str, Any] = {}
    for purpose in sorted(runs_by_purpose):
        run_map = runs_by_purpose[purpose]
        run_ids = sorted(run_map)
        keys = sorted({k for per_run in run_map.values() for k in per_run})
        tools_doc: dict[str, dict[str, Any]] = {}
        for track, tool in keys:
            participating = [rid for rid in run_ids if (track, tool) in run_map[rid]]
            tp_sets = [run_map[rid][(track, tool)]["tp"] for rid in participating]
            fp_sets = [run_map[rid][(track, tool)]["fp"] for rid in participating]

            pairwise_list: list[dict[str, Any]] = []
            for i in range(len(participating)):
                for j in range(i + 1, len(participating)):
                    pairwise_list.append(
                        {
                            "run_a": participating[i],
                            "run_b": participating[j],
                            "tp_jaccard": jaccard_index(tp_sets[i], tp_sets[j]),
                            "fp_jaccard": jaccard_index(fp_sets[i], fp_sets[j]),
                        }
                    )

            all_a_ids = sorted({gid for rid in participating for gid in run_map[rid][(track, tool)]["outcome_a"]})
            changed_tp = [
                gid
                for gid in all_a_ids
                if len({run_map[rid][(track, tool)]["outcome_a"].get(gid, "") for rid in participating}) > 1
            ]
            all_b_ids = sorted({gid for rid in participating for gid in run_map[rid][(track, tool)]["outcome_b"]})
            changed_fp = [
                gid
                for gid in all_b_ids
                if len({run_map[rid][(track, tool)]["outcome_b"].get(gid, "") for rid in participating}) > 1
            ]

            tp_j_vals = [p["tp_jaccard"] for p in pairwise_list]
            fp_j_vals = [p["fp_jaccard"] for p in pairwise_list]
            tools_doc.setdefault(track, {})[tool] = {
                "runs": participating,
                "pairwise": pairwise_list,
                "min_tp_jaccard": min(tp_j_vals) if tp_j_vals else None,
                "mean_tp_jaccard": (sum(tp_j_vals) / len(tp_j_vals)) if tp_j_vals else None,
                "min_fp_jaccard": min(fp_j_vals) if fp_j_vals else None,
                "mean_fp_jaccard": (sum(fp_j_vals) / len(fp_j_vals)) if fp_j_vals else None,
                "changed_tp_ids": changed_tp,
                "changed_fp_ids": changed_fp,
            }
        purposes_doc[purpose] = {"runs": run_ids, "tracks": tools_doc}

    return {
        "schema": STABILITY_SCHEMA,
        "generated_at": utc_now_iso(),
        "purposes": purposes_doc,
    }


def write_stability(results_dir: Path | str) -> dict[str, Any]:
    """Compute and write results/summary/stability.json."""
    doc = compute_stability(results_dir)
    out_path = Path(results_dir) / "summary" / "stability.json"
    write_json(out_path, doc)
    return doc
