output "resource_count" {
  value = length(aws_sns_topic.main) + length(aws_sns_topic_policy.main-policy)
}

output "topic_tags_all" {
  value = try(aws_sns_topic.main[0].tags_all, {})
}
