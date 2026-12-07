output "resource_count" {
  value = (
    length(aws_kms_key.main) +
    length(aws_kms_alias.main) +
    length(aws_kms_key.exposed) +
    length(aws_kms_alias.exposed)
  )
}

output "key_rotation_tags_all" {
  value = try(aws_kms_key.main[0].tags_all, {})
}
