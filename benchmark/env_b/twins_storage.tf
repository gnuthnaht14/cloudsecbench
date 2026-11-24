# Safe ENV B twins for S3, Glacier, and EBS.

# s3.allow_cleartext: private bucket + BPA + explicit Deny on aws:SecureTransport = false.
resource "aws_s3_bucket" "allow_cleartext_twin" {
  count         = local.en_s3_cleartext ? 1 : 0
  bucket_prefix = "csb-envb-s3ssl-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "allow_cleartext_twin" {
  count                   = local.en_s3_cleartext ? 1 : 0
  bucket                  = aws_s3_bucket.allow_cleartext_twin[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "allow_cleartext_twin" {
  count  = local.en_s3_cleartext ? 1 : 0
  bucket = aws_s3_bucket.allow_cleartext_twin[0].id
  depends_on = [
    aws_s3_bucket_public_access_block.allow_cleartext_twin,
  ]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.allow_cleartext_twin[0].arn,
          "${aws_s3_bucket.allow_cleartext_twin[0].arn}/*",
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      },
    ]
  })
}

# s3.no_logging: private bucket + BPA + access logging delivered to dedicated target bucket.
resource "aws_s3_bucket" "s3_access_logs_target" {
  count         = local.en_s3_logging ? 1 : 0
  bucket_prefix = "csb-envb-s3logdst-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "s3_access_logs_target" {
  count                   = local.en_s3_logging ? 1 : 0
  bucket                  = aws_s3_bucket.s3_access_logs_target[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "s3_access_logs_target" {
  count  = local.en_s3_logging ? 1 : 0
  bucket = aws_s3_bucket.s3_access_logs_target[0].id

  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}

resource "aws_s3_bucket_acl" "s3_access_logs_target" {
  count      = local.en_s3_logging ? 1 : 0
  bucket     = aws_s3_bucket.s3_access_logs_target[0].id
  acl        = "log-delivery-write"
  depends_on = [aws_s3_bucket_ownership_controls.s3_access_logs_target]
}

resource "aws_s3_bucket" "no_logging_twin" {
  count         = local.en_s3_logging ? 1 : 0
  bucket_prefix = "csb-envb-s3log-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "no_logging_twin" {
  count                   = local.en_s3_logging ? 1 : 0
  bucket                  = aws_s3_bucket.no_logging_twin[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_logging" "no_logging_twin" {
  count         = local.en_s3_logging ? 1 : 0
  bucket        = aws_s3_bucket.no_logging_twin[0].id
  target_bucket = aws_s3_bucket.s3_access_logs_target[0].id
  target_prefix = "access-logs/"
  depends_on    = [aws_s3_bucket_acl.s3_access_logs_target]
}

# s3.no_versioning: private bucket + BPA + versioning Enabled.
resource "aws_s3_bucket" "no_versioning_twin" {
  count         = local.en_s3_versioning ? 1 : 0
  bucket_prefix = "csb-envb-s3ver-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "no_versioning_twin" {
  count                   = local.en_s3_versioning ? 1 : 0
  bucket                  = aws_s3_bucket.no_versioning_twin[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "no_versioning_twin" {
  count  = local.en_s3_versioning ? 1 : 0
  bucket = aws_s3_bucket.no_versioning_twin[0].id

  versioning_configuration {
    status = "Enabled"
  }
}

# s3.website_enabled: private bucket + BPA, no website configuration.
resource "aws_s3_bucket" "website_enabled_twin" {
  count         = local.en_s3_website ? 1 : 0
  bucket_prefix = "csb-envb-s3noweb-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "website_enabled_twin" {
  count                   = local.en_s3_website ? 1 : 0
  bucket                  = aws_s3_bucket.website_enabled_twin[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# s3.s3_getobject_only: private bucket + BPA, no public GetObject policy.
resource "aws_s3_bucket" "s3_getobject_only_twin" {
  count         = local.en_s3_getonly ? 1 : 0
  bucket_prefix = "csb-envb-s3priv-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "s3_getobject_only_twin" {
  count                   = local.en_s3_getonly ? 1 : 0
  bucket                  = aws_s3_bucket.s3_getobject_only_twin[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# glacier.glacier_public: private bucket + BPA + Glacier lifecycle transition.
resource "aws_s3_bucket" "glacier_public_twin" {
  count         = local.en_glacier_public ? 1 : 0
  bucket_prefix = "csb-envb-glacier-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "glacier_public_twin" {
  count                   = local.en_glacier_public ? 1 : 0
  bucket                  = aws_s3_bucket.glacier_public_twin[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "glacier_public_twin" {
  count  = local.en_glacier_public ? 1 : 0
  bucket = aws_s3_bucket.glacier_public_twin[0].id

  rule {
    id     = "to-glacier"
    status = "Enabled"

    filter { prefix = "" }

    transition {
      days          = 30
      storage_class = "GLACIER"
    }
  }
}

# ebs.ebs_default_encryption_disabled: regional EBS default encryption enabled.
resource "aws_ebs_encryption_by_default" "ebs_default_encryption_disabled_twin" {
  count   = local.en_ebs_default ? 1 : 0
  enabled = true
}

# ebs.ebs_volume_unencrypted: encrypted EBS volume.
resource "aws_ebs_volume" "ebs_volume_unencrypted_twin" {
  count             = local.en_ebs_volume ? 1 : 0
  availability_zone = data.aws_availability_zones.available[0].names[0]
  size              = 1
  encrypted         = true
}

# ebs.ebs_snapshot_unencrypted: encrypted source volume + encrypted snapshot.
resource "aws_ebs_volume" "ebs_snapshot_source_twin" {
  count             = local.en_ebs_snapshot ? 1 : 0
  availability_zone = data.aws_availability_zones.available[0].names[0]
  size              = 1
  encrypted         = true
}

resource "aws_ebs_snapshot" "ebs_snapshot_unencrypted_twin" {
  count     = local.en_ebs_snapshot ? 1 : 0
  volume_id = aws_ebs_volume.ebs_snapshot_source_twin[0].id
}
