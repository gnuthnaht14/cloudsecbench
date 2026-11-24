mock_provider "aws" {}

variables {
  aws_region = "ap-southeast-2"
  env        = "B"
  run_id     = "r20261124-1"
}

run "empty_enabled_findings" {
  command = plan

  variables {
    enabled_findings = []
  }

  assert {
    condition     = output.twin_counts.total == 0
    error_message = "Expected 0 ENV B resources when enabled_findings = []"
  }
}

run "twin_s3_public_only" {
  command = plan

  variables {
    enabled_findings = ["s3.s3_public"]
  }

  assert {
    condition     = output.twin_counts.s3_public == 2 && output.twin_counts.total == 2
    error_message = "Expected only the 2 s3_public twin resources (bucket + public access block)"
  }

  assert {
    condition     = output.provider_default_tags["cloudsecbench:env"] == "B" && output.provider_default_tags["cloudsecbench:run"] == "r20261124-1"
    error_message = "Expected ENV B default_tags configured"
  }
}

run "twin_ec2_known_port_only" {
  command = plan

  variables {
    enabled_findings = ["ec2.security_group_opens_known_port_to_all"]
  }

  assert {
    condition     = output.twin_counts.ec2_known_port == 2 && output.twin_counts.total == 2
    error_message = "Expected only the 2 EC2 twin resources (vpc + sg)"
  }
}

run "twin_kms_key_rotation_only" {
  command = plan

  variables {
    enabled_findings = ["kms.key_rotation_disabled"]
  }

  assert {
    condition     = output.twin_counts.kms_rotation == 1 && output.twin_counts.total == 1
    error_message = "Expected only the 1 KMS key twin"
  }
}

run "twin_sns_topic_world_only" {
  command = plan

  variables {
    enabled_findings = ["sns.topic_world_policy"]
  }

  override_data {
    target = data.aws_caller_identity.current[0]
    values = {
      account_id = "111111111111"
    }
  }

  assert {
    condition     = output.twin_counts.sns_world == 2 && output.twin_counts.total == 2
    error_message = "Expected only the 2 SNS twin resources (topic + policy)"
  }
}

run "twin_cloudtrail_log_validation_only" {
  command = plan

  variables {
    enabled_findings = ["cloudtrail.no_log_file_validation"]
  }

  override_data {
    target = data.aws_caller_identity.current[0]
    values = {
      account_id = "111111111111"
    }
  }

  override_resource {
    target = aws_s3_bucket.cloudtrail_twin_logs[0]
    values = {
      bucket = "csb-envb-mock-ctlogs"
    }
  }

  assert {
    condition     = output.twin_counts.cloudtrail == 4 && output.twin_counts.total == 4
    error_message = "Expected only the 4 CloudTrail twin resources (bucket + bpa + policy + trail)"
  }
}

run "reject_invalid_finding_format" {
  command = plan

  variables {
    enabled_findings = ["bad-id"]
  }

  expect_failures = [
    var.enabled_findings,
  ]
}
