# CloudSecBench

CloudSecBench is an automated, API-verified benchmark for evaluating AWS cloud security posture management (CSPM) tools and Infrastructure-as-Code (IaC) scanners against intentionally misconfigured resources (**ENV A**) and compliant control twins (**ENV B**).

> **Heritage:** The vulnerable Terraform corpus (`sadcloud/` and `modules/aws/`) is a modernized fork of [nccgroup/sadcloud](https://github.com/nccgroup/sadcloud), updated for Terraform `>= 1.5` and AWS Provider `v5`, paired with independent `boto3` API verifiers, compliant ENV B controls, scanner adapters, and deterministic offline scoring.

## Overview

- **Catalog & Verified Ground Truth:** Tracks 84 wired SadCloud misconfiguration flags across 22 AWS services (`benchmark/mappings/sadcloud_groundtruth.yaml`), yielding 50 API-verified ground-truth entries (47 in `A1`, 3 in `A2`, plus 50 compliant twins in `B`) under AWS Free Plan constraints in `ap-southeast-2`.
- **Evaluated Scanners:**
  - **Runtime CSPM:** Prowler (`5.48.0`), ScoutSuite (`5.14.0`), Steampipe/Powerpipe (`2.5.1` / `1.6.0`), CloudSploit (`cf9cd42d`)
  - **IaC (Terraform `plan.json`):** Checkov (`3.4.11`), Trivy (`0.76.2`)
- **Offline Reproducibility:** Saved verification outputs, resource indices, and normalized scanner findings in `results/<run_id>/` allow re-running scoring (`TPR`, `FPR`, `Coverage`, `Recall_app`, Youden's J, exact McNemar tests, Wilson 95% CIs, cross-run Jaccard stability) and report generation completely offline without AWS credentials.
- **Additional Scenarios:** Includes modernized threat scenarios under `scenarios/` (such as `threat-11-scenario-log-wiper` for CloudTrail detection latency evaluation).

## Repository Layout

| Path | Description |
|---|---|
| `sadcloud/`, `modules/aws/` | Modernized SadCloud Terraform root for ENV A (`A1` / `A2`) |
| `benchmark/env_b/` | Compliant control twin Terraform root for ENV B |
| `benchmark/mappings/` | Ground-truth catalog (`sadcloud_groundtruth.yaml`) and per-tool capability matrices (`capability/*.yaml`) |
| `benchmark/verify/` | Independent read-only `boto3` API verifiers |
| `benchmark/tools/` | Ground-truth and mapping validator (`validate_mapping.py`) |
| `harness/` | CLI (`python -m harness.cli`), Terraform runners, resource indexing, leftover cleanup checks, scanner adapters, scoring, and HTML/Markdown reporting |
| `results/` | Saved run metadata, verification reports, normalized findings, scores, and summary reports |
| `scenarios/` | Threat simulation scenarios (Threat 6 and Threat 11) |
| `docs/` | Detailed documentation: [architecture](docs/architecture.md), [methodology](docs/methodology.md), [AWS setup](docs/aws-setup.md), and [benchmark yield](docs/benchmark-yield.md) |
| `tests/` | Offline unit tests (`pytest`) with mocked AWS responses via `botocore.stub.Stubber` |

## Quick Start (Offline Verification & Scoring)

Requirements: Python `3.10+`, `PyYAML`, `boto3`, and `pytest` (for running unit tests).

```sh
# Validate ground-truth schema, Terraform wiring, and verifier resolution
python benchmark/tools/validate_mapping.py

# Re-compute metrics and reports offline from a saved run
python -m harness.cli score --run-id r20261126-1
python -m harness.cli report --run-id r20261126-1

# Run the offline test suite
python -m pytest
```

## Live Benchmark Execution

> **Security & Cost Warning:** Live deployment provisions **intentionally vulnerable** AWS resources and incurs AWS charges. **Never run against a production account.** Use a dedicated disposable AWS account with budget guardrails and destroy resources immediately after scanning.

See [docs/aws-setup.md](docs/aws-setup.md) and [docs/architecture.md](docs/architecture.md) for IAM role policies, region setup (`CLOUDSECBENCH_REGION`), account safety checks (`CLOUDSECBENCH_ACCOUNT_ID`), and full CLI steps (`baseline`, `deploy`, `verify`, `scan`, `destroy`, `cleanup`, `score`, `report`).

## Standalone SadCloud Terraform Usage

To run the underlying `sadcloud/` Terraform root manually:

1. Configure AWS credentials (`AWS_PROFILE` or environment variables) and target region.
2. Initialize Terraform:
   ```sh
   cd sadcloud
   terraform init
   ```
3. Plan, apply, and tear down:
   ```sh
   terraform plan -var="all_findings=true"
   terraform apply -var="all_findings=true"
   terraform destroy -var="all_findings=true"
   ```

See [AUDIT_FINDINGS.md](AUDIT_FINDINGS.md) for the record of Terraform v5 compatibility and security-logic fixes applied to the inherited SadCloud modules and scenarios.
