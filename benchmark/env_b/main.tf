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

  # Batch 1 corpus twins
  en_s3_cleartext   = contains(local.enabled, "s3.allow_cleartext")
  en_s3_logging     = contains(local.enabled, "s3.no_logging")
  en_s3_versioning  = contains(local.enabled, "s3.no_versioning")
  en_s3_website     = contains(local.enabled, "s3.website_enabled")
  en_s3_getonly     = contains(local.enabled, "s3.s3_getobject_only")
  en_glacier_public = contains(local.enabled, "glacier.glacier_public")
  en_ebs_default    = contains(local.enabled, "ebs.ebs_default_encryption_disabled")
  en_ebs_volume     = contains(local.enabled, "ebs.ebs_volume_unencrypted")
  en_ebs_snapshot   = contains(local.enabled, "ebs.ebs_snapshot_unencrypted")
  en_kms_exposed    = contains(local.enabled, "kms.kms_key_exposed")
  en_sqs_world      = contains(local.enabled, "sqs.queue_world_policy")
  en_ecr_scan       = contains(local.enabled, "ecr.ecr_scanning_disabled")
  en_ecr_public     = contains(local.enabled, "ecr.ecr_repo_public")
  en_cw_alarm       = contains(local.enabled, "cloudwatch.alarm_without_actions")
  en_ses_world      = contains(local.enabled, "ses.identity_world_policy")

  # Batch 2 corpus twins (CloudTrail account, Config, IAM, EC2, ELB)
  en_ct_no_data      = contains(local.enabled, "cloudtrail.no_data_logging")
  en_ct_no_logging   = contains(local.enabled, "cloudtrail.no_logging")
  en_ct_not_conf     = contains(local.enabled, "cloudtrail.not_configured")
  en_ct_account_safe = local.en_ct_no_data || local.en_ct_no_logging || local.en_ct_not_conf
  en_config_rec      = contains(local.enabled, "config.config_recorder_not_configured")
  en_iam_pw_len      = contains(local.enabled, "iam.password_policy_minimum_length")
  en_iam_pw_lower    = contains(local.enabled, "iam.password_policy_no_lowercase_required")
  en_iam_pw_num      = contains(local.enabled, "iam.password_policy_no_numbers_required")
  en_iam_pw_upper    = contains(local.enabled, "iam.password_policy_no_uppercase_required")
  en_iam_pw_sym      = contains(local.enabled, "iam.password_policy_no_symbol_required")
  en_iam_pw_reuse    = contains(local.enabled, "iam.password_policy_reuse_enabled")
  en_iam_pw_exp      = contains(local.enabled, "iam.password_policy_expiration_threshold")
  en_iam_pw_policy = (
    local.en_iam_pw_len
    || local.en_iam_pw_lower
    || local.en_iam_pw_num
    || local.en_iam_pw_upper
    || local.en_iam_pw_sym
    || local.en_iam_pw_reuse
    || local.en_iam_pw_exp
  )
  en_iam_assume_all    = contains(local.enabled, "iam.assume_role_policy_allows_all")
  en_iam_assume_no_mfa = contains(local.enabled, "iam.assume_role_no_mfa")
  en_iam_admin_policy  = contains(local.enabled, "iam.admin_iam_policy")
  en_ec2_public_ip     = contains(local.enabled, "ec2.instance_with_public_ip")
  en_ec2_userdata      = contains(local.enabled, "ec2.instance_with_user_data_secrets")
  en_ec2_instance_safe = local.en_ec2_public_ip || local.en_ec2_userdata
  en_sg_all_all        = contains(local.enabled, "ec2.security_group_opens_all_ports_to_all")
  en_sg_all_self       = contains(local.enabled, "ec2.security_group_opens_all_ports_to_self")
  en_sg_icmp_all       = contains(local.enabled, "ec2.security_group_opens_icmp_to_all")
  en_sg_plaintext      = contains(local.enabled, "ec2.security_group_opens_plaintext_port")
  en_sg_port_range     = contains(local.enabled, "ec2.security_group_opens_port_range")
  en_sg_port_all       = contains(local.enabled, "ec2.security_group_opens_port_to_all")
  en_sg_aws_banned     = contains(local.enabled, "ec2.security_group_whitelists_aws_ip_from_banned_region")
  en_sg_aws            = contains(local.enabled, "ec2.security_group_whitelists_aws")
  en_sg_unknown_cidrs  = contains(local.enabled, "ec2.ec2_security_group_whitelists_unknown_cidrs")
  en_sg_unused         = contains(local.enabled, "ec2.ec2_unused_security_group")
  en_sg_unneeded       = contains(local.enabled, "ec2.ec2_unneeded_security_group")
  en_sg_unexpected     = contains(local.enabled, "ec2.ec2_unexpected_security_group")
  en_sg_overlapping    = contains(local.enabled, "ec2.ec2_overlapping_security_group")
  en_elb_logs          = contains(local.enabled, "elb.no_access_logs")

  needs_subnet = local.en_ec2_instance_safe || local.en_sg_unused
  needs_vpc = (
    local.en_ec2_known_port
    || local.needs_subnet
    || local.en_sg_all_all
    || local.en_sg_all_self
    || local.en_sg_icmp_all
    || local.en_sg_plaintext
    || local.en_sg_port_range
    || local.en_sg_port_all
    || local.en_sg_aws_banned
    || local.en_sg_aws
    || local.en_sg_unknown_cidrs
    || local.en_sg_unneeded
    || local.en_sg_unexpected
    || local.en_sg_overlapping
  )

  needs_caller_id = (
    local.en_sns_world
    || local.en_ct_log_val
    || local.en_sqs_world
    || local.en_ecr_public
    || local.en_ses_world
    || local.en_ct_account_safe
    || local.en_config_rec
    || local.en_iam_assume_all
    || local.en_iam_assume_no_mfa
  )
  needs_azs = local.en_ebs_volume || local.en_ebs_snapshot || local.en_elb_logs || local.needs_subnet
}

data "aws_caller_identity" "current" {
  count = local.needs_caller_id ? 1 : 0
}

data "aws_availability_zones" "available" {
  count = local.needs_azs ? 1 : 0
  state = "available"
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
  count = local.needs_vpc ? 1 : 0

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
  count = (local.en_ct_log_val || local.en_ct_account_safe) ? 1 : 0

  bucket_prefix = "csb-envb-ctlogs-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "cloudtrail_twin_logs" {
  count = (local.en_ct_log_val || local.en_ct_account_safe) ? 1 : 0

  bucket                  = aws_s3_bucket.cloudtrail_twin_logs[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "cloudtrail_twin_logs" {
  count = (local.en_ct_log_val || local.en_ct_account_safe) ? 1 : 0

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
