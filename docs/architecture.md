# CloudSecBench Architecture

CloudSecBench is an automated benchmark for evaluating AWS cloud posture scanners (runtime CSPM tools and IaC scanners) against API-verified misconfigurations and safe control resources.

## Repository Layout

| Component | Path | Purpose |
|---|---|---|
| Vulnerable environment (ENV A) | `sadcloud/`, `modules/aws/` | Modernized sadcloud Terraform root controlled via `enabled_findings`, split into `A1` and `A2` on conflicting flags |
| Safe control environment (ENV B) | `benchmark/env_b/` | Dedicated Terraform root deploying one compliant twin per corpus entry plus compliant account-level settings |
| Ground truth & mappings | `benchmark/mappings/` | `sadcloud_groundtruth.yaml` (corpus catalog) and `capability/<tool>.yaml` (rule-to-GT mappings) |
| API verifiers | `benchmark/verify/` | Independent, read-only `boto3` checks confirming whether each misconfiguration is active on AWS |
| Mapping validator | `benchmark/tools/validate_mapping.py` | Validates ground-truth schema, Terraform wiring, and verifier resolution |
| Benchmark harness | `harness/` | CLI (`cli.py`), Terraform wrappers, resource indexing, leftover checks, adapters, scoring, and reporting |
| Run artifacts | `results/<run_id>/` | Saved run metadata, resource indices, verification outputs, normalized findings, scores, and reports |
| Case study | `scenarios/threat-11-scenario-log-wiper/` | CloudTrail log-tampering simulation for MTTD evaluation |

## Execution Flow

Environments run sequentially in a single AWS account and region (`CLOUDSECBENCH_REGION`) so account-wide settings and scanners do not interfere with each other:

1. **`bench baseline`** — scans the empty account before deployment to capture pre-existing findings.
2. **`bench deploy --env <A1|A2|B> --live`** — saves a Terraform plan (`plan.json` for IaC tools), applies it, and builds `resource_index.json` mapping each enabled GT ID to its live ARNs, resource IDs, and Terraform address.
3. **`bench verify --env <A1|A2|B>`** — executes read-only `boto3` checks (`benchmark/verify/`) and writes `verify.json`.
4. **`bench scan --env <A1|A2|B> --tools <...>`** — runs configured runtime/IaC adapters after a settling wait and normalizes findings and errors into JSONL.
5. **`bench destroy --env <A1|A2|B> --live`** — tears down deployed Terraform resources.
6. **`bench cleanup --env <A1|A2|B>`** — verifies no tagged or fixed-name leftovers remain (excluding KMS keys in `PendingDeletion` and terminated/deleted EC2 records).
7. **`bench score`** and **`bench report`** — compute metrics offline from saved artifacts and render `summary.md` and `report.html`.

## Run Directory Layout

```
results/<run_id>/
├── run.json                  # Run metadata, git commit, capability commits, enabled IDs
├── versions.json             # Pinned Terraform, provider, Python, boto3, and tool versions
├── steps.jsonl               # Timestamped step execution log
├── baseline/
│   ├── raw/<tool>/           # Gitignored raw scanner output
│   └── normalized/           # <tool>.findings.jsonl, <tool>.errors.jsonl
├── <A1|A2|B>/
│   ├── plan.json             # Gitignored saved Terraform plan JSON
│   ├── resource_index.json   # GT ID -> ARNs, IDs, and Terraform addresses
│   ├── verify.json           # Independent boto3 verification results
│   ├── raw/<tool>/           # Gitignored raw scanner output
│   ├── normalized/           # Normalized findings and tool errors
│   └── cleanup.json          # Post-destroy leftover and account-state report
├── scores/                   # outcomes.csv, metrics.json, pairwise.csv, extra_findings.csv
└── report/                   # summary.md, report.html
```
