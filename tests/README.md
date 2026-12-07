# Tests

```sh
python3 -m pytest
```

Requirements:
- Python 3.10+, pytest, PyYAML, and boto3.
- No AWS credentials required. Tests are strictly offline and mock AWS calls using `botocore.stub.Stubber` or local fixtures.

## Test Suites

| File | Scope |
|---|---|
| `test_validate_mapping.py` | Ground-truth YAML schema validation, CIS export, Prowler check-ID validation, and consistency with `sadcloud/main.tf` |
| `test_verify.py`, `test_verify_batch1.py`, `test_verify_batch2.py` | Read-only `boto3` verification functions (`true`, `false`, and API error propagation) using `Stubber` |
| `test_resource_index.py` | Resource index extraction (`arn`, `ids`, `tf_address`) from Terraform state JSON |
| `test_cleanup.py` | Leftover resource checks, KMS pending-deletion filtering, and stale EC2 tag filtering |
| `test_adapter_prowler.py` | Prowler OCSF normalization, `AccessDenied` error capture, exit-code handling, and version checks |
| `test_adapter_scoutsuite.py` | ScoutSuite JS/JSON normalization, collection error capture, and exit-code `200` handling |
| `test_adapter_steampipe.py` | Steampipe/Powerpipe benchmark export normalization, exit-code handling, and missing-export checks |
| `test_adapter_cloudsploit.py` | CloudSploit JSON normalization, warning/error capture, and CodeStar shim handling |
| `test_adapter_checkov.py` | Checkov Terraform `plan.json` scan normalization and IaC address matching |
| `test_adapter_trivy.py` | Trivy Terraform `plan.json` scan normalization and IaC address matching |
| `test_scoring.py` | Resource/account/IaC matching, baseline subtraction, miss labels, Wilson CI, McNemar, and Jaccard stability |
| `test_report.py` | Offline Markdown and HTML/SVG report generation from saved run artifacts |
| `test_cli.py` | CLI orchestration, contract validation, and pre-flight safety guards |
| `test_log_wiper_safety.py` | Dry-run and target-trail safety checks for the log-wiper simulation script |

Terraform roots (`sadcloud/` and `benchmark/env_b/`) are validated offline with `terraform test` using `mock_provider "aws"`.
