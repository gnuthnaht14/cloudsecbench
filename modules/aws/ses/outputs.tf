output "resource_count" {
  value = (
    length(aws_ses_domain_identity.main) +
    length(aws_ses_domain_dkim.main) +
    length(aws_ses_identity_policy.main)
  )
}
