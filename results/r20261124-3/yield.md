# CloudSecBench Benchmark Yield Report

- **Ground truth:** `benchmark/mappings/sadcloud_groundtruth.yaml` (84 wired sadcloud flags)
- **Verification run:** `r20261124-3` (region `ap-southeast-2`, created `2026-11-24T09:24:28Z`)
- **Verified Ground Truth (`|GT|`):** **50 / 84** (59.5%)

## 1. Selection & Verification Funnel

| Stage | Count | Share of 84 | Notes |
|---|---:|---:|---|
| Wired sadcloud flags | 84 | 100.0% | 23 AWS Terraform modules |
| Excluded before corpus | 34 | 40.5% | See Section 4 |
| Corpus candidates | 50 | 59.5% | `mvp`: 5, `target`: 45; `A1`: 47, `A2`: 3 |
| API-verified GT (`A=true`, `B=false`) | 50 | 59.5% | 0 verification errors; cleanup empty: A1=True, A2=True, B=True |

## 2. Yield by AWS Service

| Service | Wired | In-corpus | Verified GT | Excluded |
|---|---:|---:|---:|---:|
| `acm` | 1 | 0 | 0 | 1 |
| `cloudformation` | 2 | 0 | 0 | 2 |
| `cloudtrail` | 6 | 4 | 4 | 2 |
| `cloudwatch` | 1 | 1 | 1 | 0 |
| `config` | 1 | 1 | 1 | 0 |
| `ebs` | 3 | 3 | 3 | 0 |
| `ec2` | 17 | 16 | 16 | 1 |
| `ecr` | 2 | 2 | 2 | 0 |
| `eks` | 4 | 0 | 0 | 4 |
| `elasticsearch` | 2 | 0 | 0 | 2 |
| `elb` | 1 | 1 | 1 | 0 |
| `elbv2` | 3 | 0 | 0 | 3 |
| `glacier` | 1 | 1 | 1 | 0 |
| `iam` | 15 | 10 | 10 | 5 |
| `kms` | 2 | 2 | 2 | 0 |
| `lightsail` | 1 | 0 | 0 | 1 |
| `rds` | 5 | 0 | 0 | 5 |
| `redshift` | 5 | 0 | 0 | 5 |
| `s3` | 7 | 6 | 6 | 1 |
| `ses` | 2 | 1 | 1 | 1 |
| `sns` | 1 | 1 | 1 | 0 |
| `sqs` | 2 | 1 | 1 | 1 |
| **Total** | **84** | **50** | **50** | **34** |

## 3. Verified Ground-Truth Composition

### By Scope

| Scope | Count | Share of GT |
|---|---:|---:|
| `resource` | 38 | 76.0% |
| `account` | 12 | 24.0% |

### By Basis

| Basis | Count | Share of GT |
|---|---:|---:|
| `cis` | 17 | 34.0% |
| `fsbp` | 12 | 24.0% |
| `vendor` | 14 | 28.0% |
| `opinion` | 7 | 14.0% |
| **`cis + fsbp` (standard subset)** | **29** | **58.0%** |

### By Taxonomy Category

| Category | Count |
|---|---:|
| `network_exposure` | 11 |
| `public_access` | 9 |
| `identity_auth` | 8 |
| `logging_monitoring` | 8 |
| `inventory_hygiene` | 4 |
| `encryption_at_rest` | 3 |
| `iam_overprivilege` | 2 |
| `encryption_in_transit` | 1 |
| `key_management` | 1 |
| `secrets_exposure` | 1 |
| `versioning_backup` | 1 |
| `vulnerability_scanning` | 1 |

## 4. Excluded Candidates (34 Entries)

### Summary by Exclusion Cause

| Cause | Count |
|---|---:|
| High-cost or failed-deploy services | 21 |
| Platform / default drift or unimplemented | 4 |
| AWS Free Plan restrictions | 3 |
| Unverified / ambiguous module behavior | 3 |
| External domain prerequisite | 2 |
| Mutually exclusive variants (2-variant cap) | 1 |

### Full Excluded Entries List

| ID | Service | Reproducible | Reason |
|---|---|---|---|
| `acm.certificate_transparency_disabled` | `acm` | `unknown` | Requires a real domain for ACM certificate issuance. |
| `cloudformation.stack_with_role` | `cloudformation` | `unknown` | Excluded from low-cost corpus: CloudFormation stack failed baseline deployment. |
| `cloudformation.stack_with_secret_output` | `cloudformation` | `unknown` | Excluded from low-cost corpus: CloudFormation stack failed baseline deployment. |
| `cloudtrail.no_global_services_logging` | `cloudtrail` | `unknown` | Unverified module behavior: module never sets is_multi_region_trail, conflating global-service logging with multi-region checks. |
| `cloudtrail.duplicated_global_services_logging` | `cloudtrail` | `yes` | Requires a third ENV A variant (conflicts with cloudtrail.no_data_logging and cloudtrail.no_logging in A1 at modules/aws/cloudtrail/main.tf:74, and with cloudtrail.not_configured in A2 at modules/aws/cloudtrail/main.tf:4); dropped under the two-variant cap. |
| `ec2.disallowed_instance_type` | `ec2` | `yes` | Blocked on AWS Free Plan in ap-southeast-2: t2.micro fails with InvalidParameterCombination (not Free-Tier eligible). |
| `eks.out_of_date` | `eks` | `no` | Non-reproducible on modern AWS: module pins EKS 1.35 (AWS blocks deprecated 1.28), above scanner out-of-date thresholds. |
| `eks.no_logs` | `eks` | `yes` | Excluded from low-cost corpus: EKS managed cluster incurs high hourly cost. |
| `eks.publicly_accessible` | `eks` | `yes` | Excluded from low-cost corpus: EKS managed cluster incurs high hourly cost. |
| `eks.globally_accessible` | `eks` | `yes` | Excluded from low-cost corpus: EKS managed cluster incurs high hourly cost. |
| `elasticsearch.elasticsearch_logging_disabled` | `elasticsearch` | `unknown` | Excluded from low-cost corpus: OpenSearch/Elasticsearch managed domain incurs high cost and is untested. |
| `elasticsearch.elasticsearch_open_access` | `elasticsearch` | `unknown` | Excluded from low-cost corpus: OpenSearch/Elasticsearch managed domain incurs high cost and is untested. |
| `elbv2.no_access_logs` | `elbv2` | `unknown` | Excluded from low-cost corpus: ELBv2 failed baseline deployment. |
| `elbv2.no_deletion_protection` | `elbv2` | `unknown` | Excluded from low-cost corpus: ELBv2 failed baseline deployment. |
| `elbv2.older_ssl_policy` | `elbv2` | `unknown` | Excluded from low-cost corpus: ELBv2 failed baseline deployment. |
| `iam.managed_allows_passrole` | `iam` | `no` | Not implemented in sadcloud: variable is wired but creates no IAM resource. |
| `iam.inline_role_policy` | `iam` | `unknown` | Unverified module behavior: policy uses Allow + NotAction on *; unverified against standard admin checks. |
| `iam.inline_group_policy` | `iam` | `unknown` | Blocked on AWS Free Plan in ap-southeast-2: iam:CreateGroup denied by built-in SCP p-escmkwmv. |
| `iam.inline_user_policy` | `iam` | `unknown` | Unverified module behavior: policy uses Allow + NotAction s3:DeleteBucket on * (near-admin heuristic). |
| `iam.admin_not_indicated_policy` | `iam` | `yes` | Blocked on AWS Free Plan in ap-southeast-2: iam:CreateGroup denied by built-in SCP p-escmkwmv. |
| `lightsail.lightsail_in_use` | `lightsail` | `unknown` | Excluded from low-cost corpus: Lightsail failed baseline deployment. |
| `rds.no_minor_upgrade` | `rds` | `unknown` | Excluded from low-cost corpus: RDS managed instance incurs high cost and failed baseline deployment. |
| `rds.backup_disabled` | `rds` | `unknown` | Excluded from low-cost corpus: RDS managed instance incurs high cost and failed baseline deployment. |
| `rds.storage_not_encrypted` | `rds` | `unknown` | Excluded from low-cost corpus: RDS managed instance incurs high cost and failed baseline deployment. |
| `rds.single_az` | `rds` | `unknown` | Excluded from low-cost corpus: RDS managed instance incurs high cost and failed baseline deployment. |
| `rds.rds_publicly_accessible` | `rds` | `unknown` | Excluded from low-cost corpus: RDS managed instance incurs high cost and failed baseline deployment. |
| `redshift.parameter_group_ssl_not_required` | `redshift` | `unknown` | Excluded from low-cost corpus: Redshift ra3.xlplus cluster incurs high hourly cost and failed baseline deployment. |
| `redshift.parameter_group_logging_disabled` | `redshift` | `unknown` | Excluded from low-cost corpus: Redshift ra3.xlplus cluster incurs high hourly cost and failed baseline deployment. |
| `redshift.cluster_publicly_accessible` | `redshift` | `unknown` | Excluded from low-cost corpus: Redshift ra3.xlplus cluster incurs high hourly cost and failed baseline deployment. |
| `redshift.cluster_no_version_upgrade` | `redshift` | `unknown` | Excluded from low-cost corpus: Redshift ra3.xlplus cluster incurs high hourly cost and failed baseline deployment. |
| `redshift.cluster_database_not_encrypted` | `redshift` | `unknown` | Excluded from low-cost corpus: Redshift ra3.xlplus cluster incurs high hourly cost and failed baseline deployment. |
| `s3.no_default_encryption` | `s3` | `no` | Non-reproducible on modern AWS: S3 enforces SSE-S3 by default on all buckets since 2023. |
| `ses.no_dkim_enabled` | `ses` | `yes` | Requires a real domain to verify DKIM on the ENV B compliant twin (example.com fails DKIM checks). |
| `sqs.sqs_server_side_encryption_disabled` | `sqs` | `no` | Non-reproducible without module changes: AWS enables SSE-SQS by default on SQS queues. |
