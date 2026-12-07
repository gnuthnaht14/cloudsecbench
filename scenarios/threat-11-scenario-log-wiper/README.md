# Threat 11 — Advanced Persistent Threats (Log Wiper)

> **Lab-only, intentionally insecure.** This scenario provisions a deliberately
> over-permissioned IAM user and sensitive-looking data so defenders can
> practise detecting APT-style behaviour. Deploy it **only** in a throwaway,
> isolated AWS account and tear it down with `terraform destroy` when done.

## Deploy (throwaway lab account only)

```bash
cd scenarios/threat-11-scenario-log-wiper

# Optional: if you prefer a provider file over AWS_* environment variables
cp provider.tf.example provider.tf

terraform init
terraform apply

# The bucket name has a random prefix, so read it from the output
BUCKET=$(terraform output -raw sensitive_data_bucket_name)

# The behaviour fixture needs boto3
python3 -m pip install --user -r requirements.txt
python simulate_apt_behavior.py --bucket "$BUCKET"
```

Tear down with `terraform destroy`.

## Scenario mapping

CSA Top Threats to Cloud Computing 2024 — **Threat 11: Advanced Persistent
Threats (APTs)**. The focus is the *anti-forensics* phase: a compromised
principal attempts to access data and then disable/delete CloudTrail to destroy
evidence.

## Resources (`main.tf`)

- `aws_s3_bucket` holding mock "confidential" data (benign CSV).
- `aws_s3_bucket` + `aws_cloudtrail` providing a multi-region audit trail with
  log-file validation enabled.
- `aws_iam_user` (`backend_service_account`) with an **intentionally
  over-permissive** inline policy: S3 read/write on the data bucket plus
  `cloudtrail:StopLogging` / `DeleteTrail` / `DescribeTrails` on `*`.
- Access keys for that user, exposed as Terraform outputs **for lab use only**.

## Behaviour fixture

`simulate_apt_behavior.py` reproduces the *sequence of API calls* a defender
should expect, so you can confirm your alerting fires. It runs in **dry-run by
default** (prints the calls it would make, changes nothing); the destructive
calls only run with the explicit `--execute` flag, which is meant solely for the
isolated lab account above.

```bash
# The bucket name has a random prefix; read it from Terraform.
BUCKET=$(terraform output -raw sensitive_data_bucket_name)

# dry-run: shows the expected API-call sequence, makes no changes
python simulate_apt_behavior.py --bucket "$BUCKET"

# lab account only: actually exercises the calls so detections can fire
python simulate_apt_behavior.py --bucket "$BUCKET" --execute
```

`--bucket` can also be supplied via the `TARGET_BUCKET` environment variable.

By default the fixture only touches the scenario trail (`org-wide-audit-trail`).
Add `--all-trails` only if you explicitly want it to tamper with every other
trail in the lab account.

Credentials come from the standard AWS credential chain (env vars / profile /
role) — nothing is hard-coded.

## Detection & Mitigation

This is the point of the scenario. A well-instrumented account should catch the
anti-forensics step long before evidence is lost.

### Signals to detect

| Step | API calls | Detection |
| --- | --- | --- |
| Data enumeration | `s3:ListBucket`, repeated `s3:GetObject` | GuardDuty `Discovery:S3/*`, `Exfiltration:S3/*`; alert on access from an unusual principal/IP. |
| Impact marker | `s3:PutObject` to a sensitive bucket | CloudTrail data-event alert on writes to the data bucket by a non-pipeline principal. |
| **Log tampering** | `cloudtrail:StopLogging`, `cloudtrail:DeleteTrail` | **Highest priority.** GuardDuty `Stealth:IAMUser/CloudTrailLoggingDisabled` and a direct EventBridge rule on these calls — must page the on-call. |

Example EventBridge pattern for the critical step:

```json
{
  "source": ["aws.cloudtrail"],
  "detail": {
    "eventSource": ["cloudtrail.amazonaws.com"],
    "eventName": ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"]
  }
}
```

### Mitigations

- **Deny trail tampering org-wide** via an SCP so even an over-permissioned user
  cannot stop logging:

  ```json
  {
    "Effect": "Deny",
    "Action": ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail"],
    "Resource": "*"
  }
  ```

- **Least privilege:** scope the IAM user's policy to the specific bucket/actions
  it needs; never grant `cloudtrail:*` on `Resource: "*"`.
- **Protect the trail:** enable log-file validation (already on here), deliver
  logs to a separate, locked-down logging account, and apply S3 Object Lock so
  log objects cannot be deleted.
- **Credential hygiene:** prefer short-lived role credentials over long-lived
  IAM user access keys; monitor key age and usage.
