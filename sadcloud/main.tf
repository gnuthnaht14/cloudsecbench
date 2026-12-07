locals {
  enabled = toset(var.enabled_findings)

  legacy_switches_enabled = (
    var.all_findings ||
    var.all_acm_findings ||
    var.all_cloudformation_findings ||
    var.all_cloudtrail_findings ||
    var.all_cloudwatch_findings ||
    var.all_config_findings ||
    var.all_ebs_findings ||
    var.all_ec2_findings ||
    var.all_ecr_findings ||
    var.all_eks_findings ||
    var.all_elasticsearch_findings ||
    var.all_elb_findings ||
    var.all_elbv2_findings ||
    var.all_glacier_findings ||
    var.all_iam_findings ||
    var.all_kms_findings ||
    var.all_lightsail_findings ||
    var.all_rds_findings ||
    var.all_redshift_findings ||
    var.all_s3_findings ||
    var.all_ses_findings ||
    var.all_sns_findings ||
    var.all_sqs_findings
  )

  network_prefixes = toset(["ec2", "elbv2", "rds", "redshift", "eks"])
  enabled_needs_network = anytrue([
    for id in local.enabled : contains(local.network_prefixes, split(".", id)[0])
  ])

  default_tags = {
    "cloudsecbench:env" = var.env
    "cloudsecbench:run" = var.run_id
  }
}

resource "terraform_data" "reject_mixed_switches" {
  count = (length(local.enabled) > 0 && local.legacy_switches_enabled) ? 1 : 0

  lifecycle {
    precondition {
      condition     = !(length(local.enabled) > 0 && local.legacy_switches_enabled)
      error_message = "Cannot combine non-empty enabled_findings with legacy all_* switches."
    }
  }
}

############## Always leave uncommented! ##############
# Creates a single VPC with a subnet, internet gateway, and associated route table.
module "network" {
  source = "../modules/aws/network"

  # This is a workaround until Terraform supports dynamic modules or counts for modules
  needs_network = local.enabled_needs_network || var.all_findings || var.all_ec2_findings || var.all_elbv2_findings || var.all_rds_findings || var.all_redshift_findings || var.all_eks_findings
}

############## SERVICES ##############

module "acm" {
  source = "../modules/aws/acm"

  certificate_transparency_disabled = contains(local.enabled, "acm.certificate_transparency_disabled") || var.all_acm_findings || var.all_findings
}

module "cloudformation" {
  source = "../modules/aws/cloudformation"

  stack_with_role          = contains(local.enabled, "cloudformation.stack_with_role") || var.all_cloudformation_findings || var.all_findings
  stack_with_secret_output = contains(local.enabled, "cloudformation.stack_with_secret_output") || var.all_cloudformation_findings || var.all_findings
}

module "cloudtrail" {
  source = "../modules/aws/cloudtrail"

  no_data_logging                    = contains(local.enabled, "cloudtrail.no_data_logging") || var.all_cloudtrail_findings || var.all_findings
  no_global_services_logging         = contains(local.enabled, "cloudtrail.no_global_services_logging") || var.all_cloudtrail_findings || var.all_findings
  no_log_file_validation             = contains(local.enabled, "cloudtrail.no_log_file_validation") || var.all_cloudtrail_findings || var.all_findings
  no_logging                         = contains(local.enabled, "cloudtrail.no_logging") || var.all_cloudtrail_findings || var.all_findings
  duplicated_global_services_logging = contains(local.enabled, "cloudtrail.duplicated_global_services_logging") || var.all_cloudtrail_findings || var.all_findings
  not_configured                     = contains(local.enabled, "cloudtrail.not_configured") || var.all_cloudtrail_findings || var.all_findings
}

module "cloudwatch" {
  source = "../modules/aws/cloudwatch"

  alarm_without_actions = contains(local.enabled, "cloudwatch.alarm_without_actions") || var.all_cloudwatch_findings || var.all_findings
}

module "config" {
  source = "../modules/aws/config"

  config_recorder_not_configured = contains(local.enabled, "config.config_recorder_not_configured") || var.all_config_findings || var.all_findings
}

module "ebs" {
  source = "../modules/aws/ebs"

  ebs_default_encryption_disabled = contains(local.enabled, "ebs.ebs_default_encryption_disabled") || var.all_ebs_findings || var.all_findings
  ebs_volume_unencrypted          = contains(local.enabled, "ebs.ebs_volume_unencrypted") || var.all_ebs_findings || var.all_findings
  ebs_snapshot_unencrypted        = contains(local.enabled, "ebs.ebs_snapshot_unencrypted") || var.all_ebs_findings || var.all_findings
}

module "ec2" {
  source = "../modules/aws/ec2"

  main_subnet_id = module.network.main_subnet_id
  vpc_id         = module.network.vpc_id

  disallowed_instance_type                            = contains(local.enabled, "ec2.disallowed_instance_type") || var.all_ec2_findings || var.all_findings
  instance_with_public_ip                             = contains(local.enabled, "ec2.instance_with_public_ip") || var.all_ec2_findings || var.all_findings
  instance_with_user_data_secrets                     = contains(local.enabled, "ec2.instance_with_user_data_secrets") || var.all_ec2_findings || var.all_findings
  security_group_opens_all_ports_to_all               = contains(local.enabled, "ec2.security_group_opens_all_ports_to_all") || var.all_ec2_findings || var.all_findings
  security_group_opens_all_ports_to_self              = contains(local.enabled, "ec2.security_group_opens_all_ports_to_self") || var.all_ec2_findings || var.all_findings
  security_group_opens_icmp_to_all                    = contains(local.enabled, "ec2.security_group_opens_icmp_to_all") || var.all_ec2_findings || var.all_findings
  security_group_opens_known_port_to_all              = contains(local.enabled, "ec2.security_group_opens_known_port_to_all") || var.all_ec2_findings || var.all_findings
  security_group_opens_plaintext_port                 = contains(local.enabled, "ec2.security_group_opens_plaintext_port") || var.all_ec2_findings || var.all_findings
  security_group_opens_port_range                     = contains(local.enabled, "ec2.security_group_opens_port_range") || var.all_ec2_findings || var.all_findings
  security_group_opens_port_to_all                    = contains(local.enabled, "ec2.security_group_opens_port_to_all") || var.all_ec2_findings || var.all_findings
  security_group_whitelists_aws_ip_from_banned_region = contains(local.enabled, "ec2.security_group_whitelists_aws_ip_from_banned_region") || var.all_ec2_findings || var.all_findings
  security_group_whitelists_aws                       = contains(local.enabled, "ec2.security_group_whitelists_aws") || var.all_ec2_findings || var.all_findings
  ec2_security_group_whitelists_unknown_cidrs         = contains(local.enabled, "ec2.ec2_security_group_whitelists_unknown_cidrs") || var.all_ec2_findings || var.all_findings
  ec2_unused_security_group                           = contains(local.enabled, "ec2.ec2_unused_security_group") || var.all_ec2_findings || var.all_findings
  ec2_unneeded_security_group                         = contains(local.enabled, "ec2.ec2_unneeded_security_group") || var.all_ec2_findings || var.all_findings
  ec2_unexpected_security_group                       = contains(local.enabled, "ec2.ec2_unexpected_security_group") || var.all_ec2_findings || var.all_findings
  ec2_overlapping_security_group                      = contains(local.enabled, "ec2.ec2_overlapping_security_group") || var.all_ec2_findings || var.all_findings
}

module "ecr" {
  source = "../modules/aws/ecr"

  ecr_scanning_disabled = contains(local.enabled, "ecr.ecr_scanning_disabled") || var.all_ecr_findings || var.all_findings
  ecr_repo_public       = contains(local.enabled, "ecr.ecr_repo_public") || var.all_ecr_findings || var.all_findings
}

module "eks" {
  source = "../modules/aws/eks"

  main_subnet_id      = module.network.main_subnet_id
  secondary_subnet_id = module.network.secondary_subnet_id
  vpc_id              = module.network.vpc_id

  out_of_date         = contains(local.enabled, "eks.out_of_date") || var.all_eks_findings || var.all_findings
  no_logs             = contains(local.enabled, "eks.no_logs") || var.all_eks_findings || var.all_findings
  publicly_accessible = contains(local.enabled, "eks.publicly_accessible") || var.all_eks_findings || var.all_findings
  globally_accessible = contains(local.enabled, "eks.globally_accessible") || var.all_eks_findings || var.all_findings
}

module "elasticsearch" {
  source = "../modules/aws/elasticsearch"

  elasticsearch_logging_disabled = contains(local.enabled, "elasticsearch.elasticsearch_logging_disabled") || var.all_elasticsearch_findings || var.all_findings
  # Keep the open-access finding observable. The module's log resource policy
  # is only created when logging is enabled, so the default (logging disabled)
  # path only adds the public domain access policy.
  elasticsearch_open_access = contains(local.enabled, "elasticsearch.elasticsearch_open_access") || var.all_elasticsearch_findings || var.all_findings
}

module "elb" {
  source = "../modules/aws/elb"

  no_access_logs = contains(local.enabled, "elb.no_access_logs") || var.all_elb_findings || var.all_findings
}

module "elbv2" {
  source = "../modules/aws/elbv2"

  main_subnet_id      = module.network.main_subnet_id
  secondary_subnet_id = module.network.secondary_subnet_id
  vpc_id              = module.network.vpc_id

  no_access_logs         = contains(local.enabled, "elbv2.no_access_logs") || var.all_elbv2_findings || var.all_findings
  no_deletion_protection = contains(local.enabled, "elbv2.no_deletion_protection") || var.all_elbv2_findings || var.all_findings
  older_ssl_policy       = contains(local.enabled, "elbv2.older_ssl_policy") || var.all_elbv2_findings || var.all_findings
}

module "glacier" {
  source = "../modules/aws/glacier"

  glacier_public = contains(local.enabled, "glacier.glacier_public") || var.all_glacier_findings || var.all_findings
}

module "iam" {
  source = "../modules/aws/iam"

  password_policy_minimum_length        = contains(local.enabled, "iam.password_policy_minimum_length") || var.all_iam_findings || var.all_findings
  password_policy_no_lowercase_required = contains(local.enabled, "iam.password_policy_no_lowercase_required") || var.all_iam_findings || var.all_findings
  password_policy_no_numbers_required   = contains(local.enabled, "iam.password_policy_no_numbers_required") || var.all_iam_findings || var.all_findings
  password_policy_no_uppercase_required = contains(local.enabled, "iam.password_policy_no_uppercase_required") || var.all_iam_findings || var.all_findings
  password_policy_no_symbol_required    = contains(local.enabled, "iam.password_policy_no_symbol_required") || var.all_iam_findings || var.all_findings
  password_policy_reuse_enabled         = contains(local.enabled, "iam.password_policy_reuse_enabled") || var.all_iam_findings || var.all_findings
  password_policy_expiration_threshold  = contains(local.enabled, "iam.password_policy_expiration_threshold") || var.all_iam_findings || var.all_findings
  managed_allows_passrole               = contains(local.enabled, "iam.managed_allows_passrole") || var.all_iam_findings || var.all_findings
  inline_role_policy                    = contains(local.enabled, "iam.inline_role_policy") || var.all_iam_findings || var.all_findings
  inline_group_policy                   = contains(local.enabled, "iam.inline_group_policy") || var.all_iam_findings || var.all_findings
  inline_user_policy                    = contains(local.enabled, "iam.inline_user_policy") || var.all_iam_findings || var.all_findings
  assume_role_policy_allows_all         = contains(local.enabled, "iam.assume_role_policy_allows_all") || var.all_iam_findings || var.all_findings
  assume_role_no_mfa                    = contains(local.enabled, "iam.assume_role_no_mfa") || var.all_iam_findings || var.all_findings
  admin_iam_policy                      = contains(local.enabled, "iam.admin_iam_policy") || var.all_iam_findings || var.all_findings
  admin_not_indicated_policy            = contains(local.enabled, "iam.admin_not_indicated_policy") || var.all_iam_findings || var.all_findings
}

module "kms" {
  source = "../modules/aws/kms"

  key_rotation_disabled = contains(local.enabled, "kms.key_rotation_disabled") || var.all_kms_findings || var.all_findings
  kms_key_exposed       = contains(local.enabled, "kms.kms_key_exposed") || var.all_kms_findings || var.all_findings
}

module "lightsail" {
  source = "../modules/aws/lightsail"

  lightsail_in_use = contains(local.enabled, "lightsail.lightsail_in_use") || var.all_lightsail_findings || var.all_findings
}

module "rds" {
  source = "../modules/aws/rds"

  main_subnet_id      = module.network.main_subnet_id
  secondary_subnet_id = module.network.secondary_subnet_id

  no_minor_upgrade        = contains(local.enabled, "rds.no_minor_upgrade") || var.all_rds_findings || var.all_findings
  backup_disabled         = contains(local.enabled, "rds.backup_disabled") || var.all_rds_findings || var.all_findings
  storage_not_encrypted   = contains(local.enabled, "rds.storage_not_encrypted") || var.all_rds_findings || var.all_findings
  single_az               = contains(local.enabled, "rds.single_az") || var.all_rds_findings || var.all_findings
  rds_publicly_accessible = contains(local.enabled, "rds.rds_publicly_accessible") || var.all_rds_findings || var.all_findings
}

module "redshift" {
  source = "../modules/aws/redshift"

  main_subnet_id = module.network.main_subnet_id

  parameter_group_ssl_not_required = contains(local.enabled, "redshift.parameter_group_ssl_not_required") || var.all_redshift_findings || var.all_findings
  parameter_group_logging_disabled = contains(local.enabled, "redshift.parameter_group_logging_disabled") || var.all_redshift_findings || var.all_findings
  cluster_publicly_accessible      = contains(local.enabled, "redshift.cluster_publicly_accessible") || var.all_redshift_findings || var.all_findings
  cluster_no_version_upgrade       = contains(local.enabled, "redshift.cluster_no_version_upgrade") || var.all_redshift_findings || var.all_findings
  cluster_database_not_encrypted   = contains(local.enabled, "redshift.cluster_database_not_encrypted") || var.all_redshift_findings || var.all_findings
}

module "s3" {
  source = "../modules/aws/s3"

  allow_cleartext       = contains(local.enabled, "s3.allow_cleartext") || var.all_s3_findings || var.all_findings
  no_default_encryption = contains(local.enabled, "s3.no_default_encryption") || var.all_s3_findings || var.all_findings
  no_logging            = contains(local.enabled, "s3.no_logging") || var.all_s3_findings || var.all_findings
  no_versioning         = contains(local.enabled, "s3.no_versioning") || var.all_s3_findings || var.all_findings
  website_enabled       = contains(local.enabled, "s3.website_enabled") || var.all_s3_findings || var.all_findings
  s3_getobject_only     = contains(local.enabled, "s3.s3_getobject_only") || var.all_s3_findings || var.all_findings
  s3_public             = contains(local.enabled, "s3.s3_public") || var.all_s3_findings || var.all_findings
}

module "ses" {
  source = "../modules/aws/ses"

  no_dkim_enabled       = contains(local.enabled, "ses.no_dkim_enabled") || var.all_ses_findings || var.all_findings
  identity_world_policy = contains(local.enabled, "ses.identity_world_policy") || var.all_ses_findings || var.all_findings
}


module "sns" {
  source = "../modules/aws/sns"

  topic_world_policy = contains(local.enabled, "sns.topic_world_policy") || var.all_sns_findings || var.all_findings
}

module "sqs" {
  source = "../modules/aws/sqs"

  queue_world_policy                  = contains(local.enabled, "sqs.queue_world_policy") || var.all_sqs_findings || var.all_findings
  sqs_server_side_encryption_disabled = contains(local.enabled, "sqs.sqs_server_side_encryption_disabled") || var.all_sqs_findings || var.all_findings
}
