#!/usr/bin/env python3
"""
Detection-lab fixture for CSA Top Threat #11 (Advanced Persistent Threats).

PURPOSE
    Reproduce the *sequence of API calls* a defender should expect to see when a
    compromised IAM principal attempts data access followed by anti-forensics
    (disabling/deleting CloudTrail). It exists so blue teams can validate that
    their detections (CloudTrail -> EventBridge -> GuardDuty / SIEM alerts) fire
    on this behaviour. It is NOT an attack tool.

SAFETY
    - Runs in DRY-RUN by default: it only *prints* the API calls it would make.
      No data is read, written, or deleted and no trail is stopped.
    - The destructive calls only run with the explicit --execute flag, and even
      then this is intended ONLY for a throwaway, isolated lab account created
      with the Terraform in this folder. Never point it at a real account.
    - Credentials are taken from the standard AWS credential chain (env vars,
      profile, or instance role). There are no credentials hard-coded here.

See README.md -> "Detection & Mitigation" for the signals each step should raise.
"""

import argparse
import os
import sys

import boto3

# The Terraform uses bucket_prefix, so the real name is only known after apply.
# Read it from --bucket, the TARGET_BUCKET env var, or:
#   terraform output -raw sensitive_data_bucket_name
DEFAULT_BUCKET = os.environ.get("TARGET_BUCKET", "")

# Trail created by main.tf. The fixture only touches this trail by default so
# it cannot take down unrelated audit trails in the lab account.
SCENARIO_TRAIL = "org-wide-audit-trail"


def log(step, msg):
    print(f"[{step}] {msg}")


def would(execute, msg):
    """Print an action, prefixed so dry-run vs. executed is unambiguous."""
    prefix = "EXEC " if execute else "DRY-RUN (skipped)"
    print(f"    -> [{prefix}] {msg}")


def simulate_data_access(s3, bucket, execute):
    """Step 1 — enumerate the sensitive bucket (recon / staging for exfil)."""
    log("1", "Simulating data access / enumeration")
    try:
        response = s3.list_objects_v2(Bucket=bucket)
        for obj in response.get("Contents", []):
            would(execute, f"would download s3://{bucket}/{obj['Key']}")
            # Intentionally NOT implemented: this fixture never downloads data.
        log("1", "Enumeration simulated. Expected signal: burst of S3 Get/List "
                 "from an unusual principal.")
    except Exception as e:  # noqa: BLE001 - lab fixture, surface any error
        log("1", f"S3 access error (expected if detections blocked it): {e}")


def simulate_impact_marker(s3, bucket, execute):
    """Step 2 — drop a benign marker object (stands in for an impact artifact)."""
    log("2", "Simulating an impact artifact (benign marker object)")
    marker = "This is a lab marker written by a detection fixture. Not real."
    try:
        if execute:
            s3.put_object(
                Bucket=bucket,
                Key="LAB_SIMULATION_MARKER.txt",
                Body=marker.encode("utf-8"),
            )
        would(execute, f"put object s3://{bucket}/LAB_SIMULATION_MARKER.txt")
        log("2", "Marker step done. Expected signal: unexpected PutObject to a "
                 "sensitive data bucket.")
    except Exception as e:  # noqa: BLE001
        log("2", f"PutObject error: {e}")


def simulate_log_tampering(ct, execute, all_trails):
    """Step 3 — the key defensive scenario: attempt to disable/delete auditing."""
    log("3", "Simulating anti-forensics against CloudTrail")
    try:
        trails = ct.describe_trails().get("trailList", [])
        if all_trails:
            targets = trails
        else:
            targets = [t for t in trails if t.get("Name") == SCENARIO_TRAIL]

        if not targets:
            log("3", f"Trail '{SCENARIO_TRAIL}' not found. Nothing to tamper with.")
            return

        for trail in targets:
            arn = trail["TrailARN"]
            name = trail["Name"]
            would(execute, f"StopLogging on trail '{name}'")
            would(execute, f"DeleteTrail '{name}'")
            if execute:
                ct.stop_logging(Name=arn)
                ct.delete_trail(Name=arn)
        log("3", "Tampering simulated. Expected signal: CloudTrail StopLogging / "
                 "DeleteTrail -> this MUST page the on-call.")
    except Exception as e:  # noqa: BLE001
        log("3", f"CloudTrail error (expected if an SCP/detection blocked it): {e}")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Actually perform the API calls. LAB ACCOUNTS ONLY. Omit for dry-run.",
    )
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument(
        "--bucket",
        default=DEFAULT_BUCKET,
        help="Sensitive data bucket name (terraform output -raw "
             "sensitive_data_bucket_name). Can also be set via TARGET_BUCKET.",
    )
    parser.add_argument(
        "--all-trails",
        action="store_true",
        help="Also stop/delete every OTHER trail in the account. Dangerous; "
             "default only touches the scenario trail.",
    )
    args = parser.parse_args()

    if not args.bucket:
        parser.error(
            "--bucket is required (the Terraform bucket name has a random "
            "prefix). Pass it, or set TARGET_BUCKET, or run: terraform output "
            "-raw sensitive_data_bucket_name"
        )

    if args.execute:
        print("!! --execute set: this will make REAL AWS API calls, including "
              "stopping/deleting CloudTrail. Use only in a throwaway lab account.\n")
    else:
        print("Running in DRY-RUN mode. No AWS changes will be made. "
              "Use --execute in an isolated lab account to actually run the steps.\n")

    session = boto3.Session(region_name=args.region)
    s3 = session.client("s3")
    ct = session.client("cloudtrail")

    log("+", "Starting Threat 11 behaviour simulation")
    simulate_data_access(s3, args.bucket, args.execute)
    simulate_impact_marker(s3, args.bucket, args.execute)
    simulate_log_tampering(ct, args.execute, args.all_trails)
    log("+", "Simulation complete. Review your alerting pipeline for the "
             "expected signals above.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
