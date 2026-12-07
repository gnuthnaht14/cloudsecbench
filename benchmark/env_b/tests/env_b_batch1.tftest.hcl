mock_provider "aws" {}

variables {
  aws_region = "ap-southeast-2"
  env        = "B"
  run_id     = "r20261124-2"
}

run "twin_s3_allow_cleartext_only" {
  command = plan

  variables {
    enabled_findings = ["s3.allow_cleartext"]
  }

  assert {
    condition     = output.twin_counts.s3_cleartext == 3 && output.twin_counts.total == 3
    error_message = "Expected only the 3 s3.allow_cleartext twin resources"
  }
}

run "twin_ebs_volume_only" {
  command = plan

  variables {
    enabled_findings = ["ebs.ebs_volume_unencrypted"]
  }

  override_data {
    target = data.aws_availability_zones.available[0]
    values = {
      names = ["ap-southeast-2a"]
    }
  }

  assert {
    condition     = output.twin_counts.ebs_volume == 1 && output.twin_counts.total == 1
    error_message = "Expected only the 1 encrypted EBS volume twin"
  }
}

run "twin_all_batch1_entries" {
  command = plan

  variables {
    enabled_findings = [
      "s3.allow_cleartext",
      "s3.no_logging",
      "s3.no_versioning",
      "s3.website_enabled",
      "s3.s3_getobject_only",
      "glacier.glacier_public",
      "ebs.ebs_default_encryption_disabled",
      "ebs.ebs_volume_unencrypted",
      "ebs.ebs_snapshot_unencrypted",
      "kms.kms_key_exposed",
      "sqs.queue_world_policy",
      "ecr.ecr_scanning_disabled",
      "ecr.ecr_repo_public",
      "cloudwatch.alarm_without_actions",
      "ses.identity_world_policy",
    ]
  }

  override_data {
    target = data.aws_caller_identity.current[0]
    values = {
      account_id = "111111111111"
    }
  }

  override_data {
    target = data.aws_availability_zones.available[0]
    values = {
      names = ["ap-southeast-2a"]
    }
  }

  assert {
    condition = (
      output.twin_counts.s3_cleartext == 3
      && output.twin_counts.s3_logging == 7
      && output.twin_counts.s3_versioning == 3
      && output.twin_counts.s3_website == 2
      && output.twin_counts.s3_getonly == 2
      && output.twin_counts.glacier_public == 3
      && output.twin_counts.ebs_default == 1
      && output.twin_counts.ebs_volume == 1
      && output.twin_counts.ebs_snapshot == 2
      && output.twin_counts.kms_exposed == 1
      && output.twin_counts.sqs_world == 2
      && output.twin_counts.ecr_scan == 1
      && output.twin_counts.ecr_public == 2
      && output.twin_counts.cw_alarm == 2
      && output.twin_counts.ses_world == 2
      && output.twin_counts.total == 34
    )
    error_message = "Expected all 34 Batch 1 ENV B twin resources to plan cleanly"
  }
}
