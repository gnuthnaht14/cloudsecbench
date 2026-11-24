# Safe ENV B twins for KMS, SQS, ECR, CloudWatch, and SES.

# kms.kms_key_exposed: KMS key using default account root policy and rotation enabled.
resource "aws_kms_key" "kms_key_exposed_twin" {
  count                   = local.en_kms_exposed ? 1 : 0
  description             = "CloudSecBench ENV B safe twin for kms.kms_key_exposed"
  enable_key_rotation     = true
  deletion_window_in_days = 7
}

# sqs.queue_world_policy: encrypted SQS queue restricted to the current AWS account.
resource "aws_sqs_queue" "queue_world_policy_twin" {
  count                   = local.en_sqs_world ? 1 : 0
  name_prefix             = "csb-envb-sqs-"
  sqs_managed_sse_enabled = true
}

data "aws_iam_policy_document" "sqs_twin_policy" {
  count = local.en_sqs_world ? 1 : 0

  statement {
    sid     = "AllowAccountQueueAccess"
    effect  = "Allow"
    actions = ["SQS:SendMessage", "SQS:ReceiveMessage", "SQS:GetQueueAttributes"]

    principals {
      type        = "AWS"
      identifiers = [data.aws_caller_identity.current[0].account_id]
    }

    resources = [aws_sqs_queue.queue_world_policy_twin[0].arn]
  }
}

resource "aws_sqs_queue_policy" "queue_world_policy_twin" {
  count     = local.en_sqs_world ? 1 : 0
  queue_url = aws_sqs_queue.queue_world_policy_twin[0].id
  policy    = data.aws_iam_policy_document.sqs_twin_policy[0].json
}

# ecr.ecr_scanning_disabled: ECR repository with scan_on_push = true.
resource "aws_ecr_repository" "ecr_scanning_disabled_twin" {
  count                = local.en_ecr_scan ? 1 : 0
  name                 = "csb-envb-ecr-scan-${var.run_id}"
  image_tag_mutability = "MUTABLE"
  force_delete         = true

  image_scanning_configuration {
    scan_on_push = true
  }
}

# ecr.ecr_repo_public: ECR repository with scan_on_push = true and account-scoped policy.
resource "aws_ecr_repository" "ecr_repo_public_twin" {
  count                = local.en_ecr_public ? 1 : 0
  name                 = "csb-envb-ecr-priv-${var.run_id}"
  image_tag_mutability = "MUTABLE"
  force_delete         = true

  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_ecr_repository_policy" "ecr_repo_public_twin" {
  count      = local.en_ecr_public ? 1 : 0
  repository = aws_ecr_repository.ecr_repo_public_twin[0].name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowAccountPull"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current[0].account_id}:root"
        }
        Action = [
          "ecr:GetDownloadUrlForLayer",
          "ecr:BatchGetImage",
          "ecr:BatchCheckLayerAvailability",
        ]
      },
    ]
  })
}

# cloudwatch.alarm_without_actions: alarm wired to an SNS topic action.
resource "aws_sns_topic" "cloudwatch_alarm_twin_target" {
  count       = local.en_cw_alarm ? 1 : 0
  name_prefix = "csb-envb-cw-alarm-"
}

resource "aws_cloudwatch_metric_alarm" "alarm_without_actions_twin" {
  count               = local.en_cw_alarm ? 1 : 0
  alarm_name          = "csb-envb-alarm-${var.run_id}"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 2
  metric_name         = "GetRequests"
  namespace           = "AWS/S3"
  period              = 120
  statistic           = "Average"
  threshold           = 10000
  alarm_actions       = [aws_sns_topic.cloudwatch_alarm_twin_target[0].arn]
}

# ses.identity_world_policy: SES domain identity with account-scoped identity policy.
resource "aws_ses_domain_identity" "identity_world_policy_twin" {
  count  = local.en_ses_world ? 1 : 0
  domain = "csb-safe-twin.example.com"
}

data "aws_iam_policy_document" "ses_twin_policy" {
  count = local.en_ses_world ? 1 : 0

  statement {
    sid     = "AllowAccountSend"
    effect  = "Allow"
    actions = ["SES:SendEmail", "SES:SendRawEmail"]

    principals {
      type        = "AWS"
      identifiers = [data.aws_caller_identity.current[0].account_id]
    }

    resources = [aws_ses_domain_identity.identity_world_policy_twin[0].arn]
  }
}

resource "aws_ses_identity_policy" "identity_world_policy_twin" {
  count    = local.en_ses_world ? 1 : 0
  name     = "csb-envb-ses-policy-${var.run_id}"
  identity = aws_ses_domain_identity.identity_world_policy_twin[0].arn
  policy   = data.aws_iam_policy_document.ses_twin_policy[0].json
}
