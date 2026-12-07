# CloudSecBench Run Report: r20261126-1

- **Purpose:** `main`
- **Region:** `ap-southeast-2`
- **Git commit:** `faa109e151f113f5abfa394cd22e791cd16cd9e7` (`git_dirty=False`)
- **Benchmark yield:** 50/50 included in GT

## RQ1: Detection Performance (Micro-Average, Basis Split & Macro)

### Track: `iac`

| Tool | \|GT_t\| | Checkable | TPR (All) | Wilson 95% CI | TPR (cis+fsbp) | FPR | Youden J | Macro TPR | Precision* | F1* |
|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|
| checkov | 49 | 33 | 0.490 | [0.356, 0.625] | 0.714 | 0.030 | 0.459 | 0.556 | 0.960 | 0.649 |
| trivy | 49 | 23 | 0.388 | [0.264, 0.528] | 0.607 | 0.174 | 0.214 | 0.428 | 0.826 | 0.528 |

*Note: Precision and F1 depend on the synthetic ENV A:ENV B ratio and should be interpreted alongside TPR/FPR/J.*

- **Union TPR (`iac`):** 25/49 (0.510)
- **Missed by all tools:** `cloudtrail.no_data_logging`, `cloudwatch.alarm_without_actions`, `config.config_recorder_not_configured`, `ebs.ebs_snapshot_unencrypted`, `ec2.ec2_overlapping_security_group`, `ec2.ec2_security_group_whitelists_unknown_cidrs`, `ec2.ec2_unexpected_security_group`, `ec2.ec2_unneeded_security_group`, `ec2.ec2_unused_security_group`, `ec2.instance_with_user_data_secrets`, `ec2.security_group_opens_icmp_to_all`, `ec2.security_group_opens_plaintext_port`, `ec2.security_group_opens_port_to_all`, `ec2.security_group_whitelists_aws`, `ec2.security_group_whitelists_aws_ip_from_banned_region`, `ecr.ecr_repo_public`, `elb.no_access_logs`, `iam.assume_role_no_mfa`, `s3.allow_cleartext`, `s3.s3_getobject_only`, `s3.website_enabled`, `ses.identity_world_policy`, `sns.topic_world_policy`, `sqs.queue_world_policy`
- **Unique to `checkov`:** `ebs.ebs_default_encryption_disabled`, `ec2.instance_with_public_ip`, `ec2.security_group_opens_known_port_to_all`, `iam.admin_iam_policy`, `iam.assume_role_policy_allows_all`, `kms.kms_key_exposed`
- **Unique to `trivy`:** `ec2.security_group_opens_all_ports_to_self`

### Track: `runtime`

| Tool | \|GT_t\| | Checkable | TPR (All) | Wilson 95% CI | TPR (cis+fsbp) | FPR | Youden J | Macro TPR | Precision* | F1* |
|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|
| cloudsploit | 50 | 37 | 0.580 | [0.442, 0.706] | 0.793 | 0.027 | 0.553 | 0.638 | 0.967 | 0.725 |
| prowler | 50 | 45 | 0.860 | [0.738, 0.930] | 1.000 | 0.000 | 0.860 | 0.806 | 1.000 | 0.925 |
| scoutsuite | 50 | 36 | 0.640 | [0.501, 0.759] | 0.724 | 0.028 | 0.612 | 0.617 | 0.970 | 0.771 |
| steampipe | 50 | 37 | 0.560 | [0.423, 0.688] | 0.655 | 0.027 | 0.533 | 0.732 | 0.966 | 0.709 |

*Note: Precision and F1 depend on the synthetic ENV A:ENV B ratio and should be interpreted alongside TPR/FPR/J.*

- **Union TPR (`runtime`):** 48/50 (0.960)
- **Missed by all tools:** `ec2.ec2_unexpected_security_group`, `ec2.ec2_unneeded_security_group`
- **Unique to `cloudsploit`:** none
- **Unique to `prowler`:** `ec2.ec2_overlapping_security_group`, `ec2.ec2_security_group_whitelists_unknown_cidrs`, `ec2.security_group_whitelists_aws_ip_from_banned_region`, `iam.password_policy_no_lowercase_required`, `iam.password_policy_no_numbers_required`, `iam.password_policy_no_symbol_required`, `iam.password_policy_no_uppercase_required`, `ses.identity_world_policy`
- **Unique to `scoutsuite`:** `ec2.security_group_opens_icmp_to_all`, `iam.assume_role_no_mfa`, `iam.assume_role_policy_allows_all`
- **Unique to `steampipe`:** `ec2.instance_with_user_data_secrets`

## RQ1: Pairwise Exact McNemar Tests

| Track | Tool A | Tool B | n | Only A (b) | Only B (c) | Exact two-sided p |
|---|---|---|---:|---:|---:|---:|
| iac | checkov | trivy | 49 | 6 | 1 | 0.125 |
| runtime | cloudsploit | prowler | 50 | 1 | 15 | 0.000518799 |
| runtime | cloudsploit | scoutsuite | 50 | 5 | 8 | 0.581055 |
| runtime | cloudsploit | steampipe | 50 | 6 | 5 | 1 |
| runtime | prowler | scoutsuite | 50 | 14 | 3 | 0.0127258 |
| runtime | prowler | steampipe | 50 | 17 | 2 | 0.000728607 |
| runtime | scoutsuite | steampipe | 50 | 12 | 8 | 0.503445 |

## RQ2: Miss Decomposition (`TPR = Coverage * Recall_app`)

### Track: `iac`

| Tool | \|GT_t\| | Coverage | Recall_app | TP | Total FN | `no_rule` | `tool_error` | `rule_missed` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| checkov | 49 | 0.673 | 0.727 | 24 | 25 | 16 | 0 | 9 |
| trivy | 49 | 0.469 | 0.826 | 19 | 30 | 26 | 0 | 4 |

### Track: `runtime`

| Tool | \|GT_t\| | Coverage | Recall_app | TP | Total FN | `no_rule` | `tool_error` | `rule_missed` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| cloudsploit | 50 | 0.740 | 0.784 | 29 | 21 | 13 | 8 | 0 |
| prowler | 50 | 0.900 | 0.956 | 43 | 7 | 5 | 0 | 2 |
| scoutsuite | 50 | 0.720 | 0.889 | 32 | 18 | 14 | 0 | 4 |
| steampipe | 50 | 0.740 | 0.757 | 28 | 22 | 13 | 0 | 9 |

## Per-Category Breakdown

### `iac` / `checkov`

| Category | GT | Checkable | TP | FN | FP | TN | TPR | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `encryption_at_rest` | 3 | 2 | 2 | 1 | 1 | 1 | 0.667 | 0.500 |
| `encryption_in_transit` | 1 | 1 | 0 | 1 | 0 | 1 | 0.000 | 0.000 |
| `iam_overprivilege` | 2 | 2 | 2 | 0 | 0 | 2 | 1.000 | 0.000 |
| `identity_auth` | 8 | 7 | 7 | 1 | 0 | 7 | 0.875 | 0.000 |
| `inventory_hygiene` | 4 | 0 | 0 | 4 | 0 | 0 | 0.000 | 0.000 |
| `key_management` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| `logging_monitoring` | 7 | 5 | 3 | 4 | 0 | 5 | 0.429 | 0.000 |
| `network_exposure` | 11 | 5 | 4 | 7 | 0 | 5 | 0.364 | 0.000 |
| `public_access` | 9 | 7 | 3 | 6 | 0 | 7 | 0.333 | 0.000 |
| `secrets_exposure` | 1 | 1 | 0 | 1 | 0 | 1 | 0.000 | 0.000 |
| `versioning_backup` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| `vulnerability_scanning` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |

### `iac` / `trivy`

| Category | GT | Checkable | TP | FN | FP | TN | TPR | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `encryption_at_rest` | 3 | 1 | 1 | 2 | 0 | 1 | 0.333 | 0.000 |
| `encryption_in_transit` | 1 | 0 | 0 | 1 | 0 | 0 | 0.000 | 0.000 |
| `iam_overprivilege` | 2 | 1 | 0 | 2 | 0 | 1 | 0.000 | 0.000 |
| `identity_auth` | 8 | 7 | 7 | 1 | 0 | 7 | 0.875 | 0.000 |
| `inventory_hygiene` | 4 | 0 | 0 | 4 | 0 | 0 | 0.000 | 0.000 |
| `key_management` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| `logging_monitoring` | 7 | 3 | 3 | 4 | 1 | 2 | 0.429 | 0.333 |
| `network_exposure` | 11 | 4 | 3 | 8 | 0 | 4 | 0.273 | 0.000 |
| `public_access` | 9 | 3 | 2 | 7 | 2 | 1 | 0.222 | 0.667 |
| `secrets_exposure` | 1 | 1 | 0 | 1 | 0 | 1 | 0.000 | 0.000 |
| `versioning_backup` | 1 | 1 | 1 | 0 | 1 | 0 | 1.000 | 1.000 |
| `vulnerability_scanning` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |

### `runtime` / `cloudsploit`

| Category | GT | Checkable | TP | FN | FP | TN | TPR | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `encryption_at_rest` | 3 | 3 | 3 | 0 | 0 | 3 | 1.000 | 0.000 |
| `encryption_in_transit` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| `iam_overprivilege` | 2 | 1 | 0 | 2 | 0 | 1 | 0.000 | 0.000 |
| `identity_auth` | 8 | 8 | 3 | 5 | 0 | 8 | 0.375 | 0.000 |
| `inventory_hygiene` | 4 | 2 | 1 | 3 | 0 | 2 | 0.250 | 0.000 |
| `key_management` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| `logging_monitoring` | 8 | 7 | 7 | 1 | 1 | 6 | 0.875 | 0.143 |
| `network_exposure` | 11 | 4 | 3 | 8 | 0 | 4 | 0.273 | 0.000 |
| `public_access` | 9 | 8 | 8 | 1 | 0 | 8 | 0.889 | 0.000 |
| `secrets_exposure` | 1 | 0 | 0 | 1 | 0 | 0 | 0.000 | 0.000 |
| `versioning_backup` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| `vulnerability_scanning` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |

### `runtime` / `prowler`

| Category | GT | Checkable | TP | FN | FP | TN | TPR | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `encryption_at_rest` | 3 | 3 | 3 | 0 | 0 | 3 | 1.000 | 0.000 |
| `encryption_in_transit` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| `iam_overprivilege` | 2 | 1 | 1 | 1 | 0 | 1 | 0.500 | 0.000 |
| `identity_auth` | 8 | 7 | 7 | 1 | 0 | 7 | 0.875 | 0.000 |
| `inventory_hygiene` | 4 | 2 | 2 | 2 | 0 | 2 | 0.500 | 0.000 |
| `key_management` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| `logging_monitoring` | 8 | 8 | 8 | 0 | 0 | 8 | 1.000 | 0.000 |
| `network_exposure` | 11 | 11 | 10 | 1 | 0 | 11 | 0.909 | 0.000 |
| `public_access` | 9 | 8 | 8 | 1 | 0 | 8 | 0.889 | 0.000 |
| `secrets_exposure` | 1 | 1 | 0 | 1 | 0 | 1 | 0.000 | 0.000 |
| `versioning_backup` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| `vulnerability_scanning` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |

### `runtime` / `scoutsuite`

| Category | GT | Checkable | TP | FN | FP | TN | TPR | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `encryption_at_rest` | 3 | 3 | 3 | 0 | 0 | 3 | 1.000 | 0.000 |
| `encryption_in_transit` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| `iam_overprivilege` | 2 | 2 | 1 | 1 | 0 | 2 | 0.500 | 0.000 |
| `identity_auth` | 8 | 4 | 4 | 4 | 0 | 4 | 0.500 | 0.000 |
| `inventory_hygiene` | 4 | 1 | 1 | 3 | 0 | 1 | 0.250 | 0.000 |
| `key_management` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| `logging_monitoring` | 8 | 8 | 7 | 1 | 1 | 7 | 0.875 | 0.125 |
| `network_exposure` | 11 | 8 | 8 | 3 | 0 | 8 | 0.727 | 0.000 |
| `public_access` | 9 | 6 | 5 | 4 | 0 | 6 | 0.556 | 0.000 |
| `secrets_exposure` | 1 | 1 | 0 | 1 | 0 | 1 | 0.000 | 0.000 |
| `versioning_backup` | 1 | 1 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| `vulnerability_scanning` | 1 | 0 | 0 | 1 | 0 | 0 | 0.000 | 0.000 |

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

## Cross-Run Stability (`purpose=main`, runs=3)

| Track | Tool | Runs | Min TP Jaccard | Mean TP Jaccard | Min FP Jaccard | Changed TP IDs |
|---|---|---|---:|---:|---:|---|
| iac | checkov | r20261125-1, r20261125-2, r20261126-1 | 1.000 | 1.000 | 1.000 | none |
| iac | trivy | r20261125-1, r20261125-2, r20261126-1 | 1.000 | 1.000 | 1.000 | none |
| runtime | cloudsploit | r20261125-1, r20261125-2, r20261126-1 | 1.000 | 1.000 | 1.000 | none |
| runtime | prowler | r20261125-1, r20261125-2, r20261126-1 | 1.000 | 1.000 | 1.000 | none |
| runtime | scoutsuite | r20261125-1, r20261125-2, r20261126-1 | 1.000 | 1.000 | 1.000 | none |
| runtime | steampipe | r20261125-1, r20261125-2, r20261126-1 | 0.000 | 0.333 | 0.000 | `cloudtrail.no_data_logging`, `cloudtrail.no_log_file_validation`, `cloudtrail.no_logging`, `cloudwatch.alarm_without_actions`, `config.config_recorder_not_configured`, `ebs.ebs_default_encryption_disabled`, `ebs.ebs_snapshot_unencrypted`, `ebs.ebs_volume_unencrypted`, `ec2.ec2_unused_security_group`, `ec2.instance_with_public_ip`, `ec2.instance_with_user_data_secrets`, `ec2.security_group_opens_known_port_to_all`, `ec2.security_group_opens_port_to_all`, `ecr.ecr_repo_public`, `ecr.ecr_scanning_disabled`, `elb.no_access_logs`, `glacier.glacier_public`, `iam.admin_iam_policy`, `kms.key_rotation_disabled`, `kms.kms_key_exposed`, `s3.allow_cleartext`, `s3.no_logging`, `s3.no_versioning`, `s3.s3_getobject_only`, `s3.s3_public`, `s3.website_enabled`, `sns.topic_world_policy`, `sqs.queue_world_policy` |

## Diagnostics

- **Extra findings (not counted as FP):** 511
- **Warnings:** 0
