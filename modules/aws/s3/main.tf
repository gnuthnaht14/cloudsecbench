locals {
  needs_main = (
    var.allow_cleartext ||
    var.no_default_encryption ||
    var.no_logging ||
    var.no_versioning ||
    var.website_enabled
  )
}

resource "aws_s3_bucket" "main" {
  count         = local.needs_main ? 1 : 0
  bucket_prefix = var.name
  force_destroy = true
}

# Separate resource instead of the deprecated inline
# `server_side_encryption_configuration` block (removed in AWS provider v6).
# When `no_default_encryption` is true the resource is not created at all, so
# the bucket stays unencrypted and scanners report the finding.
resource "aws_s3_bucket_server_side_encryption_configuration" "main" {
  count  = (local.needs_main && !var.no_default_encryption) ? 1 : 0
  bucket = aws_s3_bucket.main[0].id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = var.sse_algorithm
    }
  }
}

# Separate resource instead of the deprecated inline `logging` block.
# It depends explicitly on the logging bucket ACL: S3 rejects the logging
# configuration while the target bucket lacks the `log-delivery-write` grant.
resource "aws_s3_bucket_logging" "main" {
  count  = (local.needs_main && !var.no_logging) ? 1 : 0
  bucket = aws_s3_bucket.main[0].id

  target_bucket = aws_s3_bucket.logging[0].id
  target_prefix = var.name

  depends_on = [
    aws_s3_bucket_ownership_controls.logging,
    aws_s3_bucket_acl.logging,
  ]
}

# Separate resource instead of the deprecated inline `versioning` block
# (supported by AWS provider v5 and required from v6 onwards).
# When `no_versioning` is true the resource is not created at all, leaving the
# bucket unversioned so scanners report the finding.
resource "aws_s3_bucket_versioning" "main" {
  count  = (local.needs_main && !var.no_versioning) ? 1 : 0
  bucket = aws_s3_bucket.main[0].id

  versioning_configuration {
    status = "Enabled"
  }
}

# Separate resource instead of the deprecated inline `website` block.
# Fixes the inverted condition: the website must exist when
# `website_enabled = true`.
resource "aws_s3_bucket_website_configuration" "main" {
  count  = var.website_enabled ? 1 : 0
  bucket = aws_s3_bucket.main[0].id

  index_document {
    suffix = "index.html"
  }
}

# --- PHẦN LOGGING (Đã fix ACL) ---
resource "aws_s3_bucket" "logging" {
  bucket_prefix = var.name
  force_destroy = true

  count = (local.needs_main && !var.no_logging) ? 1 : 0
}

resource "aws_s3_bucket_ownership_controls" "logging" {
  bucket = aws_s3_bucket.logging[0].id
  count  = (local.needs_main && !var.no_logging) ? 1 : 0

  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}

resource "aws_s3_bucket_acl" "logging" {
  bucket = aws_s3_bucket.logging[0].id
  acl    = var.bucket_acl
  count  = (local.needs_main && !var.no_logging) ? 1 : 0

  depends_on = [aws_s3_bucket_ownership_controls.logging]
}
# ---------------------------------

data "aws_iam_policy_document" "force_ssl_only_access" {
  count = (local.needs_main && !var.allow_cleartext) ? 1 : 0

  # Force SSL access
  statement {
    sid = "ForceSSLOnlyAccess"

    effect = "Deny"

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    actions = ["s3:*"]

    resources = [
      aws_s3_bucket.main[0].arn,
      "${aws_s3_bucket.main[0].arn}/*",
    ]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "force_ssl_only_access" {
  bucket = aws_s3_bucket.main[0].id
  policy = data.aws_iam_policy_document.force_ssl_only_access[0].json

  # If cleartext is allowed, do NOT add the deny-insecure-transport policy:
  # the bucket then lacks an SSL-only policy, which is the finding scanners
  # look for. The condition used to be inverted, so enabling the finding
  # actually made the bucket stricter and suppressed it.
  count = (local.needs_main && !var.allow_cleartext) ? 1 : 0
}

# --- PHẦN GETONLY (Đã thêm Fix gỡ khiên) ---
data "aws_iam_policy_document" "getonly" {
  statement {
    effect = "Allow"

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    actions = ["s3:GetObject"]

    resources = [
      aws_s3_bucket.getonly[0].arn,
      "${aws_s3_bucket.getonly[0].arn}/*",
    ]
  }

  count = var.s3_getobject_only ? 1 : 0
}

resource "aws_s3_bucket" "getonly" {
  bucket_prefix = "sadcloudhetonlys3"
  force_destroy = true

  count = var.s3_getobject_only ? 1 : 0
}

# FIX MỚI THÊM: Gỡ Block Public Access cho bucket GetOnly
resource "aws_s3_bucket_public_access_block" "getonly_fix" {
  count  = var.s3_getobject_only ? 1 : 0
  bucket = aws_s3_bucket.getonly[0].id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "getonly" {
  bucket = aws_s3_bucket.getonly[0].id
  policy = data.aws_iam_policy_document.getonly[0].json

  count = var.s3_getobject_only ? 1 : 0

  # Quan trọng: Chờ gỡ khiên xong mới dán policy
  depends_on = [aws_s3_bucket_public_access_block.getonly_fix]
}
# ------------------------------------------


# --- PHẦN PUBLIC (Đã fix trước đó) ---
data "aws_iam_policy_document" "public" {
  statement {
    effect = "Allow"

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    actions = ["s3:*"]

    resources = [
      aws_s3_bucket.public[0].arn,
      "${aws_s3_bucket.public[0].arn}/*",
    ]
  }

  count = var.s3_public ? 1 : 0
}

resource "aws_s3_bucket" "public" {
  bucket_prefix = "sadcloudhetonlys3"
  force_destroy = true

  count = var.s3_public ? 1 : 0
}

resource "aws_s3_bucket_public_access_block" "public_fix" {
  count  = var.s3_public ? 1 : 0
  bucket = aws_s3_bucket.public[0].id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "public" {
  bucket = aws_s3_bucket.public[0].id
  policy = data.aws_iam_policy_document.public[0].json

  count      = var.s3_public ? 1 : 0
  depends_on = [aws_s3_bucket_public_access_block.public_fix]
}
# -------------------------------------