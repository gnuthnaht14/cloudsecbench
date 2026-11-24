output "i7_and_network_counts" {
  value = {
    network       = module.network.resource_count
    cloudtrail    = module.cloudtrail.resource_count
    s3            = module.s3.resource_count
    ses           = module.ses.resource_count
    eks           = module.eks.resource_count
    elasticsearch = module.elasticsearch.resource_count
  }
}

output "m1_counts" {
  value = {
    s3_s3_public   = module.s3.resource_count
    ec2_known_port = module.ec2.known_port_sg_count
    kms_rotation   = module.kms.resource_count
    sns_world      = module.sns.resource_count
    cloudtrail     = module.cloudtrail.resource_count
  }
}

output "provider_default_tags" {
  value = local.default_tags
}

output "m1_tags" {
  value = {
    s3_s3_public   = module.s3.public_bucket_tags_all
    ec2_known_port = module.ec2.known_port_sg_tags_all
    kms_rotation   = module.kms.key_rotation_tags_all
    sns_world      = module.sns.topic_tags_all
    cloudtrail     = module.cloudtrail.main_trail_tags_all
  }
}
