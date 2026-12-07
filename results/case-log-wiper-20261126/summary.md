# Case Study: Log-Wiper MTTD (`threat-11-scenario-log-wiper`)

- **Region:** `ap-southeast-2`
- **Generated at:** `2026-11-26T04:58:28.749Z`
- **Cleanup verified clean:** `True`

## 1. Pre-Attack IaC Posture (`checkov` & `trivy` on `plan.json`)

| Tool | Duration (s) | FAIL Findings | Unique Rules |
|---|---:|---:|---|
| checkov | 22.49 | 19 | `CKV2_AWS_10`, `CKV2_AWS_6`, `CKV2_AWS_61`, `CKV2_AWS_62`, `CKV_AWS_144`, `CKV_AWS_145`, `CKV_AWS_18`, `CKV_AWS_21`, `CKV_AWS_252`, `CKV_AWS_273`, `CKV_AWS_35`, `CKV_AWS_40` |
| trivy | 1.71 | 18 | `AWS-0015`, `AWS-0086`, `AWS-0087`, `AWS-0089`, `AWS-0090`, `AWS-0091`, `AWS-0093`, `AWS-0094`, `AWS-0132`, `AWS-0162` |

## 2. Per-Trial MTTD from CloudTrail `eventTime` (seconds)

| Trial | EB `StopLogging` (s) | EB `DeleteTrail` (s) | CT Lookup `StopLogging` (s) | CT Lookup `DeleteTrail` (s) |
|---|---:|---:|---:|---:|
| 1 | N/A | N/A | 131.703 | 130.972 |
| 2 | N/A | N/A | 137.849 | 138.125 |
| 3 | N/A | N/A | 99.279 | 99.565 |
| **Mean** | **None** | **None** | **122.944** | **122.887** |

## 3. Notes

- Blocked by Free Plan SCP p-escmkwmv (guardduty:ListDetectors explicit deny)
