data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

resource "aws_s3_bucket" "glacier_bucket" {
  # S3 bucket names are global, so include the region too; otherwise the same
  # account cannot deploy the scenario in two regions.
  bucket        = "sadcloud-public-glacier-${data.aws_caller_identity.current.account_id}-${data.aws_region.current.name}"
  count         = var.glacier_public ? 1 : 0
  force_destroy = true

  tags = {
    Name      = "sadcloud-public-glacier"
    ManagedBy = "terraform"
  }
}

resource "aws_s3_bucket_public_access_block" "glacier" {
  bucket                  = aws_s3_bucket.glacier_bucket[0].id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
  count                   = var.glacier_public && var.allow_public_policy ? 1 : 0
}

resource "aws_s3_bucket_policy" "glacier_public_policy" {
  bucket     = aws_s3_bucket.glacier_bucket[0].id
  count      = var.glacier_public && var.allow_public_policy ? 1 : 0
  depends_on = [aws_s3_bucket_public_access_block.glacier]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PublicReadGetObject"
      Effect    = "Allow"
      Principal = "*"
      Action    = ["s3:GetObject"]
      Resource  = "${aws_s3_bucket.glacier_bucket[0].arn}/*"
    }]
  })
}

resource "aws_s3_bucket_lifecycle_configuration" "glacier" {
  bucket = aws_s3_bucket.glacier_bucket[0].id
  count  = var.glacier_public ? 1 : 0

  rule {
    id     = "to-glacier"
    status = "Enabled"

    filter { prefix = "" }

    transition {
      days          = var.glacier_transition_days
      storage_class = "GLACIER"
    }
  }
}
