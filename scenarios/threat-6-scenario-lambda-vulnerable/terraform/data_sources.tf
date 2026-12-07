#AWS Account Id
data "aws_caller_identity" "current" {}

# Region actually used by the provider (avoids drift from var.region)
data "aws_region" "current" {}
