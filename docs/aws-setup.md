# AWS Setup and Environment Notes

## Account Guardrails & Roles

Live benchmark runs use a dedicated single AWS account with zero long-lived IAM user access keys:

- **Authentication:** Temporary console-session credentials via `aws login` (`cloudsecbench-login`), exported to Terraform/boto3 via `aws configure export-credentials --format process`.
- **IAM Roles (1-hour sessions):**
  - `cloudsecbench-deploy` (`AdministratorAccess`) — used only by `bench deploy` and `bench destroy`.
  - `cloudsecbench-scan-prowler` (`SecurityAudit`, `ViewOnlyAccess`, plus `harness/adapters/policies/prowler.json`).
  - `cloudsecbench-scan-scoutsuite` (`SecurityAudit`, `ReadOnlyAccess`, plus `harness/adapters/policies/scoutsuite.json`).
- **Budget Guardrails:** `cloudsecbench-budget` alerts at 25 / 50 / 75 USD actual spend; `bench` enforces a hard stop at **75 USD**.
- **Pre-flight Safety Checks:** `CLOUDSECBENCH_ACCOUNT_ID` must match `sts:GetCallerIdentity`, `CLOUDSECBENCH_REGION` must be explicitly set, mutating commands require `--live`, and no other environment state or non-empty `cleanup.json` may exist.

## Free Plan Region & Service Constraints

Under AWS's built-in Free Plan account-access SCP (`p-fol6e9oq`), regional workloads are permitted in `ap-southeast-2` while `us-east-1` is denied until upgrading to a Paid Plan.

Empirical single-service Terraform apply/destroy checks in `ap-southeast-2` across the 14 low-cost candidate services:

| Service | Usability | Notes |
|---|---|---|
| `s3`, `glacier`, `ebs`, `kms`, `sns`, `sqs`, `ecr`, `cloudwatch`, `ses`, `cloudtrail`, `config`, `elb` | Usable | Clean apply & destroy (KMS keys enter free `PendingDeletion` window) |
| `iam` | Partial (10/15) | `iam:CreateGroup` denied by SCP `p-escmkwmv` (excludes `inline_group_policy`, `admin_not_indicated_policy`); 3 other wired flags are unimplemented or unverified |
| `ec2` | Partial (16/17) | `t3.micro` usable; `t2.micro` blocked by Free Tier restriction (`disallowed_instance_type`) |

## ENV A Variant Split

Mutually exclusive Terraform flags in `sadcloud` are separated into two sequential ENV A variants:
- **A1 (47 corpus entries):** All compatible resource- and account-scope misconfigurations (`cloudtrail.no_data_logging`, `cloudtrail.no_logging`, `iam.assume_role_policy_allows_all`, etc.).
- **A2 (3 corpus entries):** `cloudtrail.not_configured`, `config.config_recorder_not_configured`, `iam.assume_role_no_mfa`.
- **Excluded:** `cloudtrail.duplicated_global_services_logging` (3-way conflict with `no_data_logging` / `no_logging` and `not_configured`).

## Pinned Scanner Versions

- **Terraform:** `1.15.8` (`hashicorp/aws v5.100.0`, `random v3.9.1`, `time v0.14.2`)
- **Prowler:** `5.48.0` (uses `--scan-unused-services`; exit code `3` indicates findings present)
- **ScoutSuite:** `5.14.0` (exit code `200` indicates non-fatal collection errors recorded in `scoutsuite_errors_aws-*.json`)
- **Steampipe + Powerpipe:** Steampipe `v2.5.1` (`aws v1.36.0`), Powerpipe `v1.6.0` (`steampipe-mod-aws-compliance v1.14.0`)
- **CloudSploit:** `cf9cd42d` (Node `v22.14.0`)
- **Checkov:** `3.4.11` (IaC track, scans saved `plan.json`)
- **Trivy:** `0.76.2` (IaC track, scans saved `plan.json`)
