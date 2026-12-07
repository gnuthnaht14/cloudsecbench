# CloudSecBench Run Report: r20261126-2

- **Purpose:** `main`
- **Region:** `ap-southeast-2`
- **Git commit:** `3f4546edc6afaafd4da9cb88fc42a67e42e011b7` (`git_dirty=False`)
- **Benchmark yield:** 50/50 included in GT

## RQ1: Detection Performance (Micro-Average, Basis Split & Macro)

### Track: `runtime`

| Tool | \|GT_t\| | Checkable | TPR (All) | Wilson 95% CI | TPR (cis+fsbp) | FPR | Youden J | Macro TPR | Precision* | F1* |
|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|
| steampipe | 50 | 37 | 0.560 | [0.423, 0.688] | 0.655 | 0.027 | 0.533 | 0.732 | 0.966 | 0.709 |

*Note: Precision and F1 depend on the synthetic ENV A:ENV B ratio and should be interpreted alongside TPR/FPR/J.*

- **Union TPR (`runtime`):** 28/50 (0.560)
- **Missed by all tools:** `cloudtrail.not_configured`, `ec2.ec2_overlapping_security_group`, `ec2.ec2_security_group_whitelists_unknown_cidrs`, `ec2.ec2_unexpected_security_group`, `ec2.ec2_unneeded_security_group`, `ec2.security_group_opens_all_ports_to_all`, `ec2.security_group_opens_all_ports_to_self`, `ec2.security_group_opens_icmp_to_all`, `ec2.security_group_opens_plaintext_port`, `ec2.security_group_opens_port_range`, `ec2.security_group_whitelists_aws`, `ec2.security_group_whitelists_aws_ip_from_banned_region`, `iam.assume_role_no_mfa`, `iam.assume_role_policy_allows_all`, `iam.password_policy_expiration_threshold`, `iam.password_policy_minimum_length`, `iam.password_policy_no_lowercase_required`, `iam.password_policy_no_numbers_required`, `iam.password_policy_no_symbol_required`, `iam.password_policy_no_uppercase_required`, `iam.password_policy_reuse_enabled`, `ses.identity_world_policy`
- **Unique to `steampipe`:** none

## RQ1: Pairwise Exact McNemar Tests

*Fewer than 2 tools in track; no pairwise McNemar comparisons.*

## RQ2: Miss Decomposition (`TPR = Coverage * Recall_app`)

### Track: `runtime`

| Tool | \|GT_t\| | Coverage | Recall_app | TP | Total FN | `no_rule` | `tool_error` | `rule_missed` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| steampipe | 50 | 0.740 | 0.757 | 28 | 22 | 13 | 0 | 9 |

## Per-Category Breakdown

### `runtime` / `steampipe`

| Category | GT | Checkable | TP | FN | FP | TN | TPR | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `encryption_at_rest` | 3 | 3 | 3 | 0 | 0 | 3 | 1.000 | 0.000 |
| `encryption_in_transit` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| `iam_overprivilege` | 2 | 1 | 1 | 1 | 0 | 1 | 0.500 | 0.000 |
| `identity_auth` | 8 | 7 | 0 | 8 | 0 | 7 | 0.000 | 0.000 |
| `inventory_hygiene` | 4 | 1 | 1 | 3 | 0 | 1 | 0.250 | 0.000 |
| `key_management` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| `logging_monitoring` | 8 | 8 | 7 | 1 | 1 | 7 | 0.875 | 0.125 |
| `network_exposure` | 11 | 4 | 3 | 8 | 0 | 4 | 0.273 | 0.000 |
| `public_access` | 9 | 8 | 8 | 1 | 0 | 8 | 0.889 | 0.000 |
| `secrets_exposure` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| `versioning_backup` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| `vulnerability_scanning` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |

## Cross-Run Stability (`purpose=main`, runs=4)

| Track | Tool | Runs | Min TP Jaccard | Mean TP Jaccard | Min FP Jaccard | Changed TP IDs |
|---|---|---|---:|---:|---:|---|
| iac | checkov | r20261125-1, r20261125-2, r20261126-1 | 1.000 | 1.000 | 1.000 | none |
| iac | trivy | r20261125-1, r20261125-2, r20261126-1 | 1.000 | 1.000 | 1.000 | none |
| runtime | cloudsploit | r20261125-1, r20261125-2, r20261126-1 | 1.000 | 1.000 | 1.000 | none |
| runtime | prowler | r20261125-1, r20261125-2, r20261126-1 | 1.000 | 1.000 | 1.000 | none |
| runtime | scoutsuite | r20261125-1, r20261125-2, r20261126-1 | 1.000 | 1.000 | 1.000 | none |
| runtime | steampipe | r20261125-1, r20261125-2, r20261126-1, r20261126-2 | 0.000 | 0.500 | 0.000 | `cloudtrail.no_data_logging`, `cloudtrail.no_log_file_validation`, `cloudtrail.no_logging`, `cloudwatch.alarm_without_actions`, `config.config_recorder_not_configured`, `ebs.ebs_default_encryption_disabled`, `ebs.ebs_snapshot_unencrypted`, `ebs.ebs_volume_unencrypted`, `ec2.ec2_unused_security_group`, `ec2.instance_with_public_ip`, `ec2.instance_with_user_data_secrets`, `ec2.security_group_opens_known_port_to_all`, `ec2.security_group_opens_port_to_all`, `ecr.ecr_repo_public`, `ecr.ecr_scanning_disabled`, `elb.no_access_logs`, `glacier.glacier_public`, `iam.admin_iam_policy`, `kms.key_rotation_disabled`, `kms.kms_key_exposed`, `s3.allow_cleartext`, `s3.no_logging`, `s3.no_versioning`, `s3.s3_getobject_only`, `s3.s3_public`, `s3.website_enabled`, `sns.topic_world_policy`, `sqs.queue_world_policy` |

## Diagnostics

- **Extra findings (not counted as FP):** 143
- **Warnings:** 0
