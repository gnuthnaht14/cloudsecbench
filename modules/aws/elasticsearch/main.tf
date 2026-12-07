
locals {
  needs_es = var.elasticsearch_logging_disabled || var.elasticsearch_open_access
}

resource "random_id" "domain_suffix" {
  count       = local.needs_es ? 1 : 0
  byte_length = 4
}

resource "aws_elasticsearch_domain" "main" {
  count = local.needs_es ? 1 : 0

  # Add random_id to domain name to ensure uniqueness when open access or logging is enabled
  domain_name           = "${var.name}-${random_id.domain_suffix[0].hex}"
  elasticsearch_version = "7.10" # Cập nhật phiên bản Elasticsearch mới nhất được hỗ trợ bởi AWS

  cluster_config {
    instance_type = "t3.small.elasticsearch" # Cập nhật loại instance mới hơn và tiết kiệm chi phí hơn
  }

  ebs_options {
    ebs_enabled = true
    volume_type = "gp2"
    volume_size = 10
  }

  log_publishing_options {
    cloudwatch_log_group_arn = aws_cloudwatch_log_group.main[0].arn
    log_type                 = "INDEX_SLOW_LOGS"
    enabled                  = !var.elasticsearch_logging_disabled
  }

  log_publishing_options {
    cloudwatch_log_group_arn = aws_cloudwatch_log_group.main[0].arn
    log_type                 = "SEARCH_SLOW_LOGS"
    enabled                  = !var.elasticsearch_logging_disabled
  }

  depends_on = [
    aws_cloudwatch_log_group.main
  ]
}

resource "aws_cloudwatch_log_group" "main" {
  count = local.needs_es ? 1 : 0

  name = var.name
}


resource "aws_cloudwatch_log_resource_policy" "main" {
  count = var.elasticsearch_open_access && !var.elasticsearch_logging_disabled ? 1 : 0

  policy_name = var.name

  policy_document = <<CONFIG
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Service": "es.amazonaws.com"
      },
      "Action": [
        "logs:PutLogEvents",
        "logs:PutLogEventsBatch",
        "logs:CreateLogStream"
      ],
      "Resource": "${aws_cloudwatch_log_group.main[0].arn}:*"
    }
  ]
}
CONFIG
}

resource "aws_elasticsearch_domain_policy" "main" {
  count = var.elasticsearch_open_access ? 1 : 0

  domain_name = aws_elasticsearch_domain.main[0].domain_name

  access_policies = <<POLICIES
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Action": "es:*",
            "Principal": "*",
            "Effect": "Allow",
            "Resource": "${aws_elasticsearch_domain.main[0].arn}/*"
        }
    ]
}
POLICIES
}
