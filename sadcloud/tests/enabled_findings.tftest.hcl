mock_provider "aws" {}

variables {
  aws_region = "ap-southeast-2"
  env        = "A1"
  run_id     = "r20261124-1"
}

run "empty_enabled_findings" {
  command = plan

  variables {
    enabled_findings = []
  }

  assert {
    condition     = output.i7_and_network_counts.network == 0
    error_message = "Expected 0 network resources when enabled_findings = []"
  }

  assert {
    condition     = output.i7_and_network_counts.cloudtrail == 0
    error_message = "Expected 0 cloudtrail resources when enabled_findings = [] (I-7)"
  }

  assert {
    condition     = output.i7_and_network_counts.s3 == 0
    error_message = "Expected 0 s3 resources when enabled_findings = [] (I-7)"
  }

  assert {
    condition     = output.i7_and_network_counts.ses == 0
    error_message = "Expected 0 ses resources when enabled_findings = [] (I-7)"
  }

  assert {
    condition     = output.i7_and_network_counts.eks == 0
    error_message = "Expected 0 eks resources when enabled_findings = [] (I-7)"
  }

  assert {
    condition     = output.i7_and_network_counts.elasticsearch == 0
    error_message = "Expected 0 elasticsearch resources when enabled_findings = [] (I-7)"
  }

  assert {
    condition     = output.m1_counts.ec2_known_port == 0 && output.m1_counts.kms_rotation == 0 && output.m1_counts.sns_world == 0
    error_message = "Expected 0 M1 resources when enabled_findings = []"
  }
}

run "m1_s3_public_only" {
  command = plan

  variables {
    enabled_findings = ["s3.s3_public"]
  }

  assert {
    condition     = output.m1_counts.s3_s3_public == 3
    error_message = "Expected only the 3 s3_public resources (bucket, public_access_block, policy)"
  }

  assert {
    condition     = output.i7_and_network_counts.network == 0 && output.i7_and_network_counts.cloudtrail == 0 && output.i7_and_network_counts.ses == 0 && output.i7_and_network_counts.eks == 0 && output.i7_and_network_counts.elasticsearch == 0
    error_message = "Expected no unrelated plumbing or I-7 resources for s3.s3_public"
  }

  assert {
    condition     = output.provider_default_tags["cloudsecbench:env"] == "A1" && output.provider_default_tags["cloudsecbench:run"] == "r20261124-1"
    error_message = "Expected default_tags configured with cloudsecbench:env and cloudsecbench:run"
  }
}

run "m1_ec2_known_port_only" {
  command = plan

  variables {
    enabled_findings = ["ec2.security_group_opens_known_port_to_all"]
  }

  override_data {
    target = module.network.data.aws_availability_zones.available
    values = {
      names = ["ap-southeast-2a", "ap-southeast-2b"]
    }
  }

  override_resource {
    target = module.network.aws_vpc.main[0]
    values = {
      ipv6_cidr_block = "2001:db8::/56"
    }
  }

  assert {
    condition     = output.m1_counts.ec2_known_port == 1 && output.i7_and_network_counts.network == 7
    error_message = "Expected 1 EC2 security group and 7 network plumbing resources"
  }

  assert {
    condition     = output.i7_and_network_counts.cloudtrail == 0 && output.i7_and_network_counts.s3 == 0
    error_message = "Expected no unrelated I-7 resources for ec2.security_group_opens_known_port_to_all"
  }

  assert {
    condition     = output.provider_default_tags["cloudsecbench:env"] == "A1" && output.provider_default_tags["cloudsecbench:run"] == "r20261124-1"
    error_message = "Expected default_tags configured with cloudsecbench:env and cloudsecbench:run"
  }
}

run "m1_kms_key_rotation_only" {
  command = plan

  variables {
    enabled_findings = ["kms.key_rotation_disabled"]
  }

  assert {
    condition     = output.m1_counts.kms_rotation == 2 && output.i7_and_network_counts.network == 0 && output.i7_and_network_counts.cloudtrail == 0
    error_message = "Expected 2 KMS resources (key + alias) and no unrelated resources"
  }

  assert {
    condition     = output.provider_default_tags["cloudsecbench:env"] == "A1" && output.provider_default_tags["cloudsecbench:run"] == "r20261124-1"
    error_message = "Expected default_tags configured with cloudsecbench:env and cloudsecbench:run"
  }
}

run "m1_sns_topic_world_only" {
  command = plan

  variables {
    enabled_findings = ["sns.topic_world_policy"]
  }

  assert {
    condition     = output.m1_counts.sns_world == 2 && output.i7_and_network_counts.network == 0 && output.i7_and_network_counts.cloudtrail == 0
    error_message = "Expected 2 SNS resources (topic + policy) and no unrelated resources"
  }

  assert {
    condition     = output.provider_default_tags["cloudsecbench:env"] == "A1" && output.provider_default_tags["cloudsecbench:run"] == "r20261124-1"
    error_message = "Expected default_tags configured with cloudsecbench:env and cloudsecbench:run"
  }
}

run "m1_cloudtrail_no_log_file_validation_only" {
  command = plan

  variables {
    enabled_findings = ["cloudtrail.no_log_file_validation"]
  }

  override_resource {
    target = module.cloudtrail.aws_s3_bucket.logging[0]
    values = {
      bucket = "sadcloud-mock-ct-bucket"
    }
  }

  assert {
    condition     = output.m1_counts.cloudtrail == 3 && output.i7_and_network_counts.network == 0 && output.i7_and_network_counts.s3 == 0
    error_message = "Expected 3 CloudTrail resources (trail + log bucket + policy) and no unrelated resources"
  }

  assert {
    condition     = output.provider_default_tags["cloudsecbench:env"] == "A1" && output.provider_default_tags["cloudsecbench:run"] == "r20261124-1"
    error_message = "Expected default_tags configured with cloudsecbench:env and cloudsecbench:run"
  }
}

run "reject_mixed_switches" {
  command = plan

  variables {
    enabled_findings = ["s3.s3_public"]
    all_s3_findings  = true
  }

  expect_failures = [
    terraform_data.reject_mixed_switches,
  ]
}

run "reject_invalid_finding_format" {
  command = plan

  variables {
    enabled_findings = ["not-a-valid-id"]
  }

  expect_failures = [
    var.enabled_findings,
  ]
}
