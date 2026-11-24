output "resource_count" {
  value = (
    length(aws_cloudtrail.main) +
    length(aws_s3_bucket.logging) +
    length(aws_s3_bucket_policy.CloudTrailS3Bucket-Policy) +
    length(aws_cloudtrail.duplicate)
  )
}

output "main_trail_tags_all" {
  value = try(aws_cloudtrail.main[0].tags_all, {})
}
