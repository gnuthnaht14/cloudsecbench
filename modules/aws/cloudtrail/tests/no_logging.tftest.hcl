mock_provider "aws" {}

run "no_logging_only" {
  command = plan

  variables {
    no_logging = true
  }

  override_resource {
    override_during = plan
    target          = aws_s3_bucket.logging[0]
    values = {
      bucket = "sadcloud-mock-bucket"
    }
  }

  assert {
    condition     = length(aws_cloudtrail.main) == 1
    error_message = "Expected aws_cloudtrail.main to exist when no_logging = true"
  }

  assert {
    condition     = aws_cloudtrail.main[0].enable_logging == false
    error_message = "Expected enable_logging to be false when no_logging = true"
  }

  assert {
    condition     = aws_cloudtrail.main[0].s3_bucket_name != null
    error_message = "Expected s3_bucket_name to be non-null when no_logging = true"
  }

  assert {
    condition     = length(aws_s3_bucket.logging) == 1
    error_message = "Expected logging S3 bucket to be created when no_logging = true"
  }

  assert {
    condition     = length(aws_s3_bucket_policy.CloudTrailS3Bucket-Policy) == 1
    error_message = "Expected logging bucket policy to be created when no_logging = true"
  }

  assert {
    condition     = length(aws_cloudtrail.duplicate) == 0
    error_message = "Expected duplicate trail not to be created when only no_logging = true"
  }
}

run "defaults" {
  command = plan

  assert {
    condition     = length(aws_cloudtrail.main) == 1
    error_message = "Expected aws_cloudtrail.main to exist with default flags"
  }

  assert {
    condition     = aws_cloudtrail.main[0].enable_logging == true
    error_message = "Expected enable_logging to be true by default"
  }

  assert {
    condition     = aws_cloudtrail.main[0].enable_log_file_validation == true
    error_message = "Expected enable_log_file_validation to be true by default"
  }

  assert {
    condition     = aws_cloudtrail.main[0].include_global_service_events == true
    error_message = "Expected include_global_service_events to be true by default"
  }

  assert {
    condition     = length(aws_cloudtrail.main[0].event_selector) == 1
    error_message = "Expected event_selector to be configured by default"
  }

  assert {
    condition     = length(aws_cloudtrail.duplicate) == 0
    error_message = "Expected duplicate trail not to exist by default"
  }
}

run "not_configured" {
  command = plan

  variables {
    not_configured = true
  }

  assert {
    condition     = length(aws_cloudtrail.main) == 0
    error_message = "Expected aws_cloudtrail.main not to exist when not_configured = true"
  }
}

run "no_log_file_validation" {
  command = plan

  variables {
    no_log_file_validation = true
  }

  assert {
    condition     = aws_cloudtrail.main[0].enable_log_file_validation == false
    error_message = "Expected enable_log_file_validation to be false when no_log_file_validation = true"
  }
}

run "no_global_services_logging" {
  command = plan

  variables {
    no_global_services_logging = true
  }

  assert {
    condition     = aws_cloudtrail.main[0].include_global_service_events == false
    error_message = "Expected include_global_service_events to be false when no_global_services_logging = true"
  }
}

run "no_data_logging" {
  command = plan

  variables {
    no_data_logging = true
  }

  assert {
    condition     = length(aws_cloudtrail.main[0].event_selector) == 0
    error_message = "Expected event_selector to be empty when no_data_logging = true"
  }
}

run "duplicated_global_services_logging" {
  command = plan

  variables {
    duplicated_global_services_logging = true
  }

  assert {
    condition     = length(aws_cloudtrail.duplicate) == 1
    error_message = "Expected duplicate trail to exist when duplicated_global_services_logging = true"
  }
}
