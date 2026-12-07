# Configuration Audit Report — cloud-benchmark

> Static review findings (`code inspection` + `terraform validate`), **without live deployment**.
> All 15 items below **have been resolved**; this report is retained for reference when
> running runtime scanners (Prowler / ScoutSuite).
>
> - Terraform: v1.17.1
> - `sadcloud/`: validate **PASS** (AWS provider v5.100.0)
> - `scenarios/threat-6/terraform`: validate **PASS** (pinned AWS `~> 5.0`, archive `~> 2.4`)
> - `scenarios/threat-11/`: validate **PASS** (pinned AWS `~> 5.0`)
>
> `terraform validate` checks syntax and type schemas only without calling AWS APIs;
> apply-time issues only surface during `plan`/`apply`.

## Status After Fixes (2026-11-10)

All 15 items fixed; `terraform validate` passes across all three roots.

| # | Resolution |
|---|---|
| 1 | Split single-line `output` into a multi-line block |
| 2 | Added `aws_s3_bucket_policy` for CloudTrail (`GetBucketAcl` + `PutObject` with `aws:SourceArn` condition) |
| 3 | Replaced hardcoded `bucket` with `bucket_prefix` (`sadcloud-apt-data-`, `sadcloud-apt-logs-`); added `sensitive_data_bucket_name` output; updated script to accept `--bucket` / `TARGET_BUCKET` |
| 4 | Added `force_destroy = true` on both buckets |
| 5 | Replaced hardcoded account ID in role ARN with `data.aws_caller_identity.current.account_id` |
| 6 | Updated Lambda runtime to `python3.12` |
| 7 | Set executable bit (`100755`) via `git update-index --chmod=+x` |
| 8 | Added `versions.tf` + `provider.tf.example` to both scenarios; pinned AWS `~> 5.0` (and `archive ~> 2.4` for Threat 6) |
| 9 | EC2: differentiated `t2.micro` (disallowed) from `t3.micro` |
| 10 | S3 website: migrated to `aws_s3_bucket_website_configuration` with `count = var.website_enabled ? 1 : 0` |
| 11 | S3 versioning: migrated to `aws_s3_bucket_versioning` |
| 12 | Removed unused `whitelist` variable |
| 13 | Updated RDS MySQL version to `8.4` (LTS) |
| 14 | Updated Threat 6 README to reference `bilbo-<cgid>` |
| 15 | Removed dead `policy_applier_lambda2_src/`, `target_lambda_src/`, and commented blocks in `lambda.tf` |

> Item #15 removed ~4.3 MB / 723 vendored files (still recoverable from git history if needed).

## Severity Summary

| # | File : line | Issue | Stage |
|---|---|---|---|
| 1 | `scenarios/threat-11-scenario-log-wiper/main.tf:59` | Invalid HCL syntax | BLOCKER (validate FAIL) |
| 2 | `scenarios/threat-11-.../main.tf:14-16` | CloudTrail log bucket missing bucket policy | BLOCKER (apply) |
| 3 | `scenarios/threat-11-.../main.tf:3,15` | Hardcoded global S3 bucket names | BLOCKER (apply) |
| 4 | `scenarios/threat-11-.../main.tf:14` | Log bucket missing `force_destroy` | BLOCKER (destroy) |
| 5 | `scenarios/threat-6-.../terraform/iam.tf:31` | Hardcoded AWS account ID in IAM policy | BLOCKER (apply) |
| 6 | `scenarios/threat-6-.../terraform/lambda.tf:65` | Deprecated Lambda runtime `python3.9` | BLOCKER (apply) |
| 7 | `scenarios/threat-6-.../terraform/resource_cleaning.sh` | Missing execute permission (`100644`) | BLOCKER (destroy) |
| 8 | Both scenarios | Missing `provider` / `required_providers` | BLOCKER (init/apply) |
| 9 | `modules/aws/ec2/main.tf:20` | Identical ternary branches neutralize finding | LOGIC |
| 10 | `modules/aws/s3/main.tf:32` | Inverted `website` condition | LOGIC |
| 11 | `modules/aws/s3/main.tf:26` | Deprecated nested `versioning {}` block (v5) | CLEANUP |
| 12 | `scenarios/threat-6-.../terraform/variables.tf:17` | Required `whitelist` variable unused | CLEANUP |
| 13 | `modules/aws/rds/main.tf:11` | MySQL 8.0 past standard support (Extended Support fees) | CLEANUP |
| 14 | `scenarios/threat-6-.../README.md:32` | README names user `threat-6` instead of `bilbo-<cgid>` | DOCS |
| 15 | `scenarios/threat-6-.../terraform/lambda_source_code/` | 723 unused vendored files for commented-out Lambda code | CLEANUP |

---

## Deploy / Destroy Blockers

### #1 — Invalid HCL Syntax (validate FAIL)
`scenarios/threat-11-scenario-log-wiper/main.tf:59`
```hcl
output "compromised_secret_key" { value = aws_iam_access_key.apt_keys.secret, sensitive = true }
```
Single-line blocks allow only one argument (`Invalid single-argument block definition`). Split into a multi-line block.

### #2 — CloudTrail Log Bucket Missing Policy
`main.tf:14-16` creates `aws_s3_bucket.cloudtrail_logs` without granting `cloudtrail.amazonaws.com` write permissions, causing `InsufficientS3BucketPolicyException`. Added `aws_s3_bucket_policy` allowing `s3:GetBucketAcl` and `s3:PutObject` scoped with `aws:SourceArn`.

### #3 — Hardcoded Bucket Names
`main.tf:3` (`company-confidential-data-apt-target`) and `:15` (`security-cloudtrail-logs-bucket`) risk global `BucketAlreadyExists` collisions. Switched to `bucket_prefix`.

### #4 — Log Bucket Missing `force_destroy`
CloudTrail writes objects into the bucket, causing `BucketNotEmpty` on `terraform destroy`. Added `force_destroy = true`.

### #5 — Hardcoded Account ID
`scenarios/threat-6-.../terraform/iam.tf:31` hardcoded `940877411605` in the role ARN. Replaced with `${data.aws_caller_identity.current.account_id}`.

### #6 — Deprecated Lambda Runtime
`scenarios/threat-6-.../terraform/lambda.tf:65` used `python3.9`, which AWS rejects for new functions. Upgraded to `python3.12`.

### #7 — Cleanup Script Missing Execute Bit
`resource_cleaning.sh` had mode `100644`, failing `local-exec` with `Permission denied`. Updated to `100755`.

### #8 — Missing Provider / Version Constraints
Both scenarios lacked `versions.tf` and `required_providers`, causing provider major-version drift (v6 vs v5). Added `versions.tf` pinning `aws ~> 5.0` and `provider.tf.example`.

---

## Simulated Misconfiguration Logic Bugs

### #9 — EC2: Identical Ternary Branches
`modules/aws/ec2/main.tf:20` had `var.disallowed_instance_type ? "t3.micro" : "t3.micro"`, so enabling the flag never produced a distinct instance type. Changed true branch to `t2.micro`.

### #10 — S3: Inverted Website Logic
`modules/aws/s3/main.tf:32` created a website only when `var.website_enabled` was `false`. Fixed condition and migrated from the deprecated inline `website {}` block to `aws_s3_bucket_website_configuration`.

---

## Cleanup & Documentation Items

- **#11** `modules/aws/s3/main.tf:26` — migrated deprecated inline `versioning {}` block to `aws_s3_bucket_versioning`.
- **#12** `scenarios/threat-6-.../terraform/variables.tf:17` — removed unused required `whitelist` variable.
- **#13** `modules/aws/rds/main.tf:11` — upgraded MySQL 8.0 to 8.4 LTS to avoid Extended Support charges.
- **#14** `scenarios/threat-6-.../README.md:32` — updated user name from `'threat-6'` to `bilbo-<cgid>`.
- **#15** `scenarios/threat-6-.../terraform/lambda_source_code/` — removed 723 dead vendored files for commented-out Lambda functions.

---

## Additional Stability Review (2026-11-13)

Post-fix inspection for apply-time and non-`us-east-1` issues resolved the following:

| Area | Before | After |
|---|---|---|
| S3 logging | Inline `logging {}` block without ACL ordering | `aws_s3_bucket_logging` with `depends_on` target bucket ACL/ownership |
| S3 default encryption | Deprecated inline `server_side_encryption_configuration` | `aws_s3_bucket_server_side_encryption_configuration` |
| EKS version | `1.28` (past extended support; creation blocked) | `1.35` |
| EC2 AMI | Ubuntu 18.04 (bionic) | Ubuntu 22.04 LTS (jammy) |
| Hardcoded AZ | `us-east-1a` in `ebs`, `lightsail`, `elb` | `data.aws_availability_zones.available.names[0]` |
| ELBv2 | Log bucket condition mismatched `aws_lb`; `.bucket_prefix` used as bucket name | Aligned `count` and used `.bucket` |
| CloudTrail data events | `values = ["arn:aws:s3:::"]` ignored by CloudTrail | `values = ["arn:aws:s3"]` |
| CloudTrail duplicate trail | Could deploy with `no_logging = true` | Added `!var.no_logging` guard |
| Redshift | `publicly_accessible` and parameter group unattached | Wired conditionally |

### Offline Verification
- `terraform validate`: **PASS** across `sadcloud/`, Threat 6, Threat 11.
- `terraform fmt -check`: clean on modified files; `git diff --check` clean.
- `bash -n resource_cleaning.sh` and `python3 -m py_compile simulate_apt_behavior.py`: OK.

### Local Tool Versions (at audit time)

| Tool | Version | Command |
|---|---|---|
| Terraform | 1.17.1 | `terraform` |
| AWS CLI | 1.46.3 | `aws` |
| Prowler | 5.48.0 | `prowler` |
| ScoutSuite | 5.14.0 | `scout` |
| boto3 | 1.44.2 | `python3 -c 'import boto3'` |

---

## Code-Side Hardening Review (2026-11-14)

| Item | Issue | Fix |
|---|---|---|
| `.gitignore` | `.terraform*` hid `.terraform.lock.hcl` | Added `!.terraform.lock.hcl` |
| `.gitignore` / README | Only `provider.tf` ignored while README mentioned `providers.tf` | Ignored `**/providers.tf`; standardized on `provider.tf` + `provider.tf.example` |
| `sadcloud/versions.tf` | `required_version = ">= 1.0"` drifted from scenarios; missing `random`, `time` | Updated to `>= 1.5`; declared `random ~> 3.6`, `time ~> 0.14` |
| `modules/aws/network` | Secondary subnet lacked route table association (internet-facing ALB failure) | Added `aws_route_table_association.secondary` |
| `modules/aws/elbv2` | Log bucket lacked ELB delivery policy; fixed IAM cert name | Added `logdelivery.elasticloadbalancing.amazonaws.com` policy; switched to `name_prefix` |
| `modules/aws/eks` | String var used as bool; `globally_accessible` commented out; deprecated `AmazonEKSServicePolicy` | Switched to `bool`; wired `public_access_cidrs`; removed deprecated policy |
| `modules/aws/s3` | `allow_cleartext` condition inverted (blocked HTTP when true) | `count = var.allow_cleartext ? 0 : 1` |
| `modules/aws/glacier` | `allow_public_policy` defaulted to `false`; bucket name lacked region | Defaulted to `true`; included region |
| `modules/aws/iam` | `0` invalid for `password_reuse_prevention` and `max_password_age` | Used `null` when disabled |
| `sadcloud/main.tf` | `elasticsearch_open_access` hardcoded to `false` | Wired to `all_elasticsearch_findings` / `all_findings` |
| `modules/aws/elasticsearch` | Log resource policy used `arn:aws:logs:*` | Scoped to `aws_cloudwatch_log_group.main` ARN |
| `sadcloud/static/*.crt.pem` | SHA-1 self-signed certificates | Regenerated with SHA-256 (valid through 2036-11-11) |
| `sadcloud/static/S3_Website_Bucket.yaml` | Global static bucket name | Parameterized as `sadcloud-s3-website-${AWS::AccountId}-${AWS::Region}` |

### Remaining Code-Side Constraints
1. **Fixed resource names** in several sadcloud modules require destroying cleanly before redeploying in the same account/region.
2. **`sadcloud/terraform-new-ver.tfvars`** is a legacy smoke-test file (removed during ENV A standardization).
3. **Account-level S3 Block Public Access**, if enabled on all 4 settings, blocks public bucket policies regardless of resource-level BPA.
4. **Account-wide side effects:** `aws_ebs_encryption_by_default` and `aws_iam_account_password_policy` are not automatically reverted on `terraform destroy`.
5. **OpenSearch public policy** may be blocked by account SCPs depending on account tier.
