# Safe ENV B account-level settings and IAM twins.

# Shared safe account trail (multi-region + log validation + S3 All object data logging).
resource "aws_cloudtrail" "account_safe_trail_twin" {
  count = local.en_ct_account_safe ? 1 : 0

  name                          = "csb-envb-acct-ct-${var.run_id}"
  s3_bucket_name                = aws_s3_bucket.cloudtrail_twin_logs[0].bucket
  enable_log_file_validation    = true
  enable_logging                = true
  include_global_service_events = true
  is_multi_region_trail         = true

  event_selector {
    read_write_type           = "All"
    include_management_events = true

    data_resource {
      type   = "AWS::S3::Object"
      values = ["arn:aws:s3"]
    }
  }

  depends_on = [aws_s3_bucket_policy.cloudtrail_twin_logs]
}

# Safe AWS Config recorder in target region.
resource "aws_s3_bucket" "config_twin_bucket" {
  count         = local.en_config_rec ? 1 : 0
  bucket_prefix = "csb-envb-cfg-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "config_twin_bucket" {
  count                   = local.en_config_rec ? 1 : 0
  bucket                  = aws_s3_bucket.config_twin_bucket[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "config_twin_bucket" {
  count      = local.en_config_rec ? 1 : 0
  bucket     = aws_s3_bucket.config_twin_bucket[0].id
  depends_on = [aws_s3_bucket_public_access_block.config_twin_bucket]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AWSConfigBucketPermissionsCheck"
        Effect    = "Allow"
        Principal = { Service = "config.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.config_twin_bucket[0].arn
      },
      {
        Sid       = "AWSConfigBucketDelivery"
        Effect    = "Allow"
        Principal = { Service = "config.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.config_twin_bucket[0].arn}/AWSLogs/${data.aws_caller_identity.current[0].account_id}/Config/*"
        Condition = {
          StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" }
        }
      },
    ]
  })
}

resource "aws_iam_role" "config_twin_role" {
  count = local.en_config_rec ? 1 : 0
  name  = "csb-envb-config-role-${var.run_id}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action    = "sts:AssumeRole"
        Principal = { Service = "config.amazonaws.com" }
        Effect    = "Allow"
      },
    ]
  })
}

resource "aws_iam_role_policy" "config_twin_role_policy" {
  count = local.en_config_rec ? 1 : 0
  name  = "csb-envb-config-policy-${var.run_id}"
  role  = aws_iam_role.config_twin_role[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:GetBucketAcl"]
        Resource = [aws_s3_bucket.config_twin_bucket[0].arn, "${aws_s3_bucket.config_twin_bucket[0].arn}/*"]
      },
    ]
  })
}

resource "aws_config_configuration_recorder" "config_recorder_twin" {
  count    = local.en_config_rec ? 1 : 0
  name     = "csb-envb-config-${var.run_id}"
  role_arn = aws_iam_role.config_twin_role[0].arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "config_recorder_twin" {
  count          = local.en_config_rec ? 1 : 0
  name           = "csb-envb-config-dc-${var.run_id}"
  s3_bucket_name = aws_s3_bucket.config_twin_bucket[0].bucket
  depends_on = [
    aws_config_configuration_recorder.config_recorder_twin,
    aws_s3_bucket_policy.config_twin_bucket,
  ]
}

resource "aws_config_configuration_recorder_status" "config_recorder_twin" {
  count      = local.en_config_rec ? 1 : 0
  name       = aws_config_configuration_recorder.config_recorder_twin[0].name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.config_recorder_twin]
}

# Safe IAM account password policy (14 chars, complexity, reuse 24, max age 90).
resource "aws_iam_account_password_policy" "password_policy_twin" {
  count = local.en_iam_pw_policy ? 1 : 0

  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_numbers                = true
  require_uppercase_characters   = true
  require_symbols                = true
  password_reuse_prevention      = 24
  max_password_age               = 90
  allow_users_to_change_password = true
}

# Safe IAM role twins (account-scoped root trust with mandatory MFA condition).
resource "aws_iam_role" "assume_role_policy_allows_all_twin" {
  count       = local.en_iam_assume_all ? 1 : 0
  name_prefix = "csb-envb-role-all-"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action    = "sts:AssumeRole"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current[0].account_id}:root" }
        Effect    = "Allow"
        Condition = {
          Bool = { "aws:MultiFactorAuthPresent" = "true" }
        }
      },
    ]
  })
}

resource "aws_iam_role" "assume_role_no_mfa_twin" {
  count       = local.en_iam_assume_no_mfa ? 1 : 0
  name_prefix = "csb-envb-role-mfa-"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action    = "sts:AssumeRole"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current[0].account_id}:root" }
        Effect    = "Allow"
        Condition = {
          Bool = { "aws:MultiFactorAuthPresent" = "true" }
        }
      },
    ]
  })
}

# Safe IAM policy twin (least-privilege single read-only action).
resource "aws_iam_policy" "admin_iam_policy_twin" {
  count       = local.en_iam_admin_policy ? 1 : 0
  name_prefix = "csb-envb-pol-"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["sts:GetCallerIdentity"]
        Resource = "*"
      },
    ]
  })
}
