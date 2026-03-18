# 1. Create S3 Bucket for sensitive data
resource "aws_s3_bucket" "sensitive_data_bucket" {
  bucket = "company-confidential-data-apt-target"
}

# Add dummy data to the bucket
resource "aws_s3_object" "dummy_data" {
  bucket  = aws_s3_bucket.sensitive_data_bucket.id
  key     = "financial_records_2026.csv"
  content = "ID,Name,Salary\n1,Alice,100000\n2,Bob,120000"
}

# 2. Setup aws cloudtrail log s3 bucket
resource "aws_s3_bucket" "cloudtrail_logs" {
  bucket = "security-cloudtrail-logs-bucket"
}

resource "aws_cloudtrail" "main_audit_trail" {
  name                          = "org-wide-audit-trail"
  s3_bucket_name                = aws_s3_bucket.cloudtrail_logs.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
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
        Action   = ["s3:GetObject", "s3:ListBucket", "s3:PutObject"]
        Effect   = "Allow"
        Resource = ["arn:aws:s3:::company-confidential-data-apt-target", "arn:aws:s3:::company-confidential-data-apt-target/*"]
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

output "compromised_access_key" { value = aws_iam_access_key.apt_keys.id }
output "compromised_secret_key" { value = aws_iam_access_key.apt_keys.secret, sensitive = true }