locals {
  enabled = toset(var.enabled_findings)

  default_tags = {
    "cloudsecbench:env" = var.env
    "cloudsecbench:run" = var.run_id
  }

  en_s3_public      = contains(local.enabled, "s3.s3_public")
  en_ec2_known_port = contains(local.enabled, "ec2.security_group_opens_known_port_to_all")
  en_kms_rotation   = contains(local.enabled, "kms.key_rotation_disabled")
  en_sns_world      = contains(local.enabled, "sns.topic_world_policy")
  en_ct_log_val     = contains(local.enabled, "cloudtrail.no_log_file_validation")

  needs_caller_id = local.en_sns_world || local.en_ct_log_val
}

data "aws_caller_identity" "current" {
  count = local.needs_caller_id ? 1 : 0
}

# 1. Safe twin for s3.s3_public: private bucket with all Block Public Access settings enabled.
resource "aws_s3_bucket" "s3_public_twin" {
  count = local.en_s3_public ? 1 : 0

  bucket_prefix = "csb-envb-s3pub-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "s3_public_twin" {
  count = local.en_s3_public ? 1 : 0

  bucket                  = aws_s3_bucket.s3_public_twin[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# 2. Safe twin for ec2.security_group_opens_known_port_to_all: VPC-local HTTPS only, no 0.0.0.0/0.
resource "aws_vpc" "env_b" {
  count = local.en_ec2_known_port ? 1 : 0

  cidr_block = "10.99.0.0/16"
}

resource "aws_security_group" "security_group_opens_known_port_to_all_twin" {
  count = local.en_ec2_known_port ? 1 : 0

  name_prefix = "csb-envb-sg-twin-"
  description = "CloudSecBench ENV B safe twin for ec2.security_group_opens_known_port_to_all"
  vpc_id      = aws_vpc.env_b[0].id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.99.0.0/16"]
  }

  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.99.0.0/16"]
  }
}

# 3. Safe twin for kms.key_rotation_disabled: customer-managed KMS key with rotation enabled.
resource "aws_kms_key" "key_rotation_disabled_twin" {
  count = local.en_kms_rotation ? 1 : 0

  description             = "CloudSecBench ENV B safe twin for kms.key_rotation_disabled"
  enable_key_rotation     = true
  deletion_window_in_days = 7
}

# 4. Safe twin for sns.topic_world_policy: SNS topic restricted to the current AWS account.
resource "aws_sns_topic" "topic_world_policy_twin" {
  count = local.en_sns_world ? 1 : 0

  name_prefix = "csb-envb-sns-twin-"
}

data "aws_iam_policy_document" "sns_twin_policy" {
  count = local.en_sns_world ? 1 : 0

  statement {
    sid     = "AllowAccountPublishSubscribe"
    effect  = "Allow"
    actions = ["SNS:Publish", "SNS:Subscribe", "SNS:GetTopicAttributes"]

    principals {
      type        = "AWS"
      identifiers = [data.aws_caller_identity.current[0].account_id]
    }

    resources = [aws_sns_topic.topic_world_policy_twin[0].arn]
  }
}

resource "aws_sns_topic_policy" "topic_world_policy_twin" {
  count = local.en_sns_world ? 1 : 0

  arn    = aws_sns_topic.topic_world_policy_twin[0].arn
  policy = data.aws_iam_policy_document.sns_twin_policy[0].json
}

# 5. Safe twin for cloudtrail.no_log_file_validation: multi-region trail with validation enabled.
resource "aws_s3_bucket" "cloudtrail_twin_logs" {
  count = local.en_ct_log_val ? 1 : 0

  bucket_prefix = "csb-envb-ctlogs-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "cloudtrail_twin_logs" {
  count = local.en_ct_log_val ? 1 : 0

  bucket                  = aws_s3_bucket.cloudtrail_twin_logs[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "cloudtrail_twin_logs" {
  count = local.en_ct_log_val ? 1 : 0

  bucket = aws_s3_bucket.cloudtrail_twin_logs[0].id
  depends_on = [
    aws_s3_bucket_public_access_block.cloudtrail_twin_logs,
  ]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AWSCloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.cloudtrail_twin_logs[0].arn
      },
      {
        Sid       = "AWSCloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.cloudtrail_twin_logs[0].arn}/AWSLogs/${data.aws_caller_identity.current[0].account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl" = "bucket-owner-full-control"
          }
        }
      },
    ]
  })
}

resource "aws_cloudtrail" "no_log_file_validation_twin" {
  count = local.en_ct_log_val ? 1 : 0

  name                          = "csb-envb-ct-twin-${var.run_id}"
  s3_bucket_name                = aws_s3_bucket.cloudtrail_twin_logs[0].bucket
  enable_log_file_validation    = true
  enable_logging                = true
  include_global_service_events = true
  is_multi_region_trail         = true

  depends_on = [aws_s3_bucket_policy.cloudtrail_twin_logs]
}
