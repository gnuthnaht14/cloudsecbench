data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  trail_name = "org-wide-audit-trail"

  # Build the trail ARN from data sources instead of the resource attribute.
  # Referencing aws_cloudtrail.main_audit_trail.arn here would create a
  # dependency cycle: the trail needs the bucket policy, the policy needs the
  # trail ARN.
  trail_arn = "arn:aws:cloudtrail:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:trail/${local.trail_name}"
}

# 1. Create S3 Bucket for sensitive data
resource "aws_s3_bucket" "sensitive_data_bucket" {
  bucket_prefix = "sadcloud-apt-data-"
  force_destroy = true

  tags = {
    Name = "company-confidential-data-apt-target"
  }
}

# Add dummy data to the bucket
resource "aws_s3_object" "dummy_data" {
  bucket  = aws_s3_bucket.sensitive_data_bucket.id
  key     = "financial_records_2026.csv"
  content = "ID,Name,Salary\n1,Alice,100000\n2,Bob,120000"
}

# 2. Setup aws cloudtrail log s3 bucket
resource "aws_s3_bucket" "cloudtrail_logs" {
  bucket_prefix = "sadcloud-apt-logs-"
  force_destroy = true

  tags = {
    Name = "security-cloudtrail-logs-bucket"
  }
}

# CloudTrail requires a bucket policy that lets the service write logs,
# otherwise trail creation fails with InsufficientS3BucketPolicyException.
data "aws_iam_policy_document" "cloudtrail_logs" {
  statement {
    sid    = "AWSCloudTrailAclCheck"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.cloudtrail_logs.arn]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }

  statement {
    sid    = "AWSCloudTrailWrite"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.cloudtrail_logs.arn}/*"]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }
}

resource "aws_s3_bucket_policy" "cloudtrail_logs" {
  bucket = aws_s3_bucket.cloudtrail_logs.id
  policy = data.aws_iam_policy_document.cloudtrail_logs.json
}

resource "aws_cloudtrail" "main_audit_trail" {
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.cloudtrail_logs.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true

  # The bucket policy must exist before the trail is created.
  depends_on = [aws_s3_bucket_policy.cloudtrail_logs]
}

# 3. Core Vulnerability: Compromised IAM User
resource "aws_iam_user" "apt_compromised_user" {
  name = "backend_service_account"
}

# Grant overly permissive policies (S3 read/write & CloudTrail manipulation)
resource "aws_iam_user_policy" "vulnerable_policy" {
  name = "over_permissive_access"
  user = aws_iam_user.apt_compromised_user.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = ["s3:GetObject", "s3:ListBucket", "s3:PutObject"]
        Effect = "Allow"
        Resource = [
          aws_s3_bucket.sensitive_data_bucket.arn,
          "${aws_s3_bucket.sensitive_data_bucket.arn}/*",
        ]
      },
      {
        Action   = ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:DescribeTrails"]
        Effect   = "Allow"
        Resource = "*" # Fatal flaw: Allows stopping any Trail
      }
    ]
  })
}

# Generate Access Keys for the attacker script
resource "aws_iam_access_key" "apt_keys" {
  user = aws_iam_user.apt_compromised_user.name
}

output "compromised_access_key" {
  value = aws_iam_access_key.apt_keys.id
}

output "compromised_secret_key" {
  value     = aws_iam_access_key.apt_keys.secret
  sensitive = true
}

# Real bucket name (uses a random prefix) needed by simulate_apt_behavior.py.
output "sensitive_data_bucket_name" {
  value = aws_s3_bucket.sensitive_data_bucket.id
}
