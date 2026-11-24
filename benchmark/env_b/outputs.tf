output "provider_default_tags" {
  value = local.default_tags
}

output "twin_counts" {
  value = {
    s3_public      = length(aws_s3_bucket.s3_public_twin) + length(aws_s3_bucket_public_access_block.s3_public_twin)
    ec2_known_port = length(aws_vpc.env_b) + length(aws_security_group.security_group_opens_known_port_to_all_twin)
    kms_rotation   = length(aws_kms_key.key_rotation_disabled_twin)
    sns_world      = length(aws_sns_topic.topic_world_policy_twin) + length(aws_sns_topic_policy.topic_world_policy_twin)
    cloudtrail     = length(aws_s3_bucket.cloudtrail_twin_logs) + length(aws_s3_bucket_public_access_block.cloudtrail_twin_logs) + length(aws_s3_bucket_policy.cloudtrail_twin_logs) + length(aws_cloudtrail.no_log_file_validation_twin)
    total = (
      length(aws_s3_bucket.s3_public_twin)
      + length(aws_s3_bucket_public_access_block.s3_public_twin)
      + length(aws_vpc.env_b)
      + length(aws_security_group.security_group_opens_known_port_to_all_twin)
      + length(aws_kms_key.key_rotation_disabled_twin)
      + length(aws_sns_topic.topic_world_policy_twin)
      + length(aws_sns_topic_policy.topic_world_policy_twin)
      + length(aws_s3_bucket.cloudtrail_twin_logs)
      + length(aws_s3_bucket_public_access_block.cloudtrail_twin_logs)
      + length(aws_s3_bucket_policy.cloudtrail_twin_logs)
      + length(aws_cloudtrail.no_log_file_validation_twin)
    )
  }
}
