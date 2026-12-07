output "bucket_id" {
  description = "the bucket id"
  value       = try(aws_s3_bucket.main[0].id, null)
}

output "resource_count" {
  value = (
    length(aws_s3_bucket.main) +
    length(aws_s3_bucket_server_side_encryption_configuration.main) +
    length(aws_s3_bucket_logging.main) +
    length(aws_s3_bucket_versioning.main) +
    length(aws_s3_bucket_website_configuration.main) +
    length(aws_s3_bucket.logging) +
    length(aws_s3_bucket_ownership_controls.logging) +
    length(aws_s3_bucket_acl.logging) +
    length(aws_s3_bucket_policy.force_ssl_only_access) +
    length(aws_s3_bucket.getonly) +
    length(aws_s3_bucket_public_access_block.getonly_fix) +
    length(aws_s3_bucket_policy.getonly) +
    length(aws_s3_bucket.public) +
    length(aws_s3_bucket_public_access_block.public_fix) +
    length(aws_s3_bucket_policy.public)
  )
}

output "public_bucket_tags_all" {
  value = try(aws_s3_bucket.public[0].tags_all, {})
}
