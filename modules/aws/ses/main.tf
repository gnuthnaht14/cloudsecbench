locals {
  needs_ses = var.no_dkim_enabled || var.identity_world_policy
}

resource "aws_ses_domain_identity" "main" {
  count  = local.needs_ses ? 1 : 0
  domain = "example.com"
}

resource "aws_ses_domain_dkim" "main" {
  domain = aws_ses_domain_identity.main[0].domain

  count = (local.needs_ses && !var.no_dkim_enabled) ? 1 : 0
}

data "aws_iam_policy_document" "main" {
  count = var.identity_world_policy ? 1 : 0

  statement {
    actions   = ["SES:SendEmail", "SES:SendRawEmail"]
    resources = [aws_ses_domain_identity.main[0].arn]

    principals {
      identifiers = ["*"]
      type        = "AWS"
    }
  }
}

resource "aws_ses_identity_policy" "main" {
  name     = var.name
  identity = aws_ses_domain_identity.main[0].arn
  policy   = data.aws_iam_policy_document.main[0].json

  count = var.identity_world_policy ? 1 : 0
}
