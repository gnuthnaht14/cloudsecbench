# Benchmark Methodology

## Ground Truth Inclusion

`benchmark/mappings/sadcloud_groundtruth.yaml` tracks all 84 misconfiguration flags wired in `sadcloud/main.tf`. An entry is included in the verified ground truth (`GT`) for a run only when independent `boto3` verification (`benchmark/verify/`) returns:
- `true` on **ENV A** (`A1` or `A2`), confirming the misconfiguration exists on AWS; and
- `false` on **ENV B**, confirming the control twin is compliant.

Entries failing verification or blocked by environment constraints are excluded from `|GT|` for all tools and recorded in the benchmark yield summary. Each corpus entry carries a `basis` classification (`cis`, `fsbp`, `vendor`, or `opinion`) so results can be reported both over the full corpus and over the `cis + fsbp` standard subset.

## Matching Rules

- **Runtime, resource-scope:** A normalized `FAIL` finding matches a GT entry if its `resource_arn` or `resource_id` appears in the entry's `resource_index.json` record **and** its rule ID maps to that GT ID in `benchmark/mappings/capability/<tool>.yaml`.
- **Runtime, account-scope:** Matches on `(account/region, rule -> GT ID)`. Baseline findings are not subtracted for account-scope entries; instead, TP is scored on ENV A and FP on ENV B.
- **IaC track:** Matches on `(tf_address, rule -> GT ID)` against the saved `plan.json`. Absence-type entries (missing trail or Config recorder) are marked `N/A` for IaC and reported separately.
- **Baseline subtraction:** Applied only to resource-scope entries on a `(resource, rule)` basis.
- **ENV B false positives:** A finding on an ENV B twin counts as `FP` only when its rule maps to that twin's own GT ID; unrelated findings on twins are ignored.

## Metrics and Miss Decomposition

Scoring decomposes end-to-end true positive rate as:

$$\text{TPR} = \text{Coverage} \times \text{Recall}_{\text{app}}$$

- **Coverage** = `|GT ∩ Checkable| / |GT|` (whether the tool has a mapped rule for the entry)
- **Recall_app** = `TP / |GT ∩ Checkable|` (whether the tool detects the entry given a rule)
- **FPR** = `FP / (FP + TN)` over the tool's `Checkable` twins in ENV B
- **Youden's J** = `TPR - FPR`

Every false negative (`FN`) receives one mutually exclusive miss label:
1. `no_rule` — no mapped rule exists in the tool's capability matrix.
2. `tool_error` — `AccessDenied`, crash, or unscanned region recorded during execution.
3. `rule_missed` — rule exists and ran without error, but failed to flag the resource.
4. `benchmark_failed` — excluded from `|GT|` due to failed provisioning or verification.

## Statistical Reporting

- **Micro-average** across all corpus entries is the primary aggregate metric; **macro-average** by taxonomy category is reported alongside it.
- **95% Wilson confidence intervals** are computed for TPR (`z = 1.959964`).
- **Exact two-sided binomial McNemar tests** compare tool pairs over shared GT entries.
- **Cross-run stability** is measured via pairwise Jaccard similarity of TP/FP sets across repeated runs (`stability.json`).
- Ambiguous findings are adjudicated deterministically via `results/adjudication.csv`.
