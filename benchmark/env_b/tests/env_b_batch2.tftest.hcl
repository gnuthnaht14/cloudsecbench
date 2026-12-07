mock_provider "aws" {}

variables {
  aws_region = "ap-southeast-2"
  env        = "B"
  run_id     = "r20261124-2"
}

run "twin_iam_password_policy_shared" {
  command = plan

  variables {
    enabled_findings = [
      "iam.password_policy_minimum_length",
      "iam.password_policy_reuse_enabled",
    ]
  }

  assert {
    condition     = output.twin_counts.iam_pw == 1 && output.twin_counts.total == 1
    error_message = "Expected 1 shared password policy twin"
  }
}

run "twin_all_50_corpus_entries" {
  command = plan

  variables {
    enabled_findings = [
      # M1 (5)
      "s3.s3_public",
      "ec2.security_group_opens_known_port_to_all",
      "kms.key_rotation_disabled",
      "sns.topic_world_policy",
      "cloudtrail.no_log_file_validation",
      # Batch 1 (15)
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
      # Batch 2 (30)
      "cloudtrail.no_data_logging",
      "cloudtrail.no_logging",
      "cloudtrail.not_configured",
      "config.config_recorder_not_configured",
      "iam.password_policy_minimum_length",
      "iam.password_policy_no_lowercase_required",
      "iam.password_policy_no_numbers_required",
      "iam.password_policy_no_uppercase_required",
      "iam.password_policy_no_symbol_required",
      "iam.password_policy_reuse_enabled",
      "iam.password_policy_expiration_threshold",
      "iam.assume_role_policy_allows_all",
      "iam.assume_role_no_mfa",
      "iam.admin_iam_policy",
      "ec2.instance_with_public_ip",
      "ec2.instance_with_user_data_secrets",
      "ec2.security_group_opens_all_ports_to_all",
      "ec2.security_group_opens_all_ports_to_self",
      "ec2.security_group_opens_icmp_to_all",
      "ec2.security_group_opens_plaintext_port",
      "ec2.security_group_opens_port_range",
      "ec2.security_group_opens_port_to_all",
      "ec2.security_group_whitelists_aws_ip_from_banned_region",
      "ec2.security_group_whitelists_aws",
      "ec2.ec2_security_group_whitelists_unknown_cidrs",
      "ec2.ec2_unused_security_group",
      "ec2.ec2_unneeded_security_group",
      "ec2.ec2_unexpected_security_group",
      "ec2.ec2_overlapping_security_group",
      "elb.no_access_logs",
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

  override_data {
    target = data.aws_ami.ubuntu[0]
    values = {
      id = "ami-0123456789abcdef0"
    }
  }

  override_data {
    target = data.aws_elb_service_account.main[0]
    values = {
      arn = "arn:aws:iam::783225319266:root"
    }
  }

  override_resource {
    target = aws_s3_bucket.cloudtrail_twin_logs[0]
    values = {
      bucket = "csb-envb-mock-ctlogs"
    }
  }

  override_resource {
    target = aws_s3_bucket.config_twin_bucket[0]
    values = {
      bucket = "csb-envb-mock-cfg"
    }
  }

  override_resource {
    target = aws_s3_bucket.elb_logs_twin[0]
    values = {
      bucket = "csb-envb-mock-elblogs"
    }
  }

  assert {
    condition = (
      output.twin_counts.ct_account == 1
      && output.twin_counts.config_rec == 8
      && output.twin_counts.iam_pw == 1
      && output.twin_counts.iam_roles == 3
      && output.twin_counts.ec2_instance == 2
      && output.twin_counts.ec2_sgs == 14
      && output.twin_counts.elb_logs == 4
    )
    error_message = "Expected all 50 corpus ENV B twins to plan cleanly"
  }
}
