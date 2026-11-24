output "resource_count" {
  value = (
    length(random_id.domain_suffix) +
    length(aws_elasticsearch_domain.main) +
    length(aws_cloudwatch_log_group.main) +
    length(aws_cloudwatch_log_resource_policy.main) +
    length(aws_elasticsearch_domain_policy.main)
  )
}
