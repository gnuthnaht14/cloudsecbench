# policy applier lambda 1 (vulnerable to sql injection)
resource "aws_iam_role" "policy_applier_lambda1" {
  name = "${var.cgid}-policy_applier_lambda1"

  inline_policy {
    name = "policy_applier_lambda1"

    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [
        {
          Action   = "iam:AttachUserPolicy"
          Effect   = "Allow"
          Resource = aws_iam_user.bilbo.arn
        },
        {
          Effect = "Allow"
          Action = [
            "logs:CreateLogStream",
            "logs:PutLogEvents"
          ]
          Resource = "arn:aws:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${var.cgid}-policy_applier_lambda1:*"
        }
      ]
    })
  }

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
        Effect = "Allow"
        Sid    = ""
      }
    ]
  })
}

data "archive_file" "policy_applier_lambda1_zip" {
  type        = "zip"
  source_dir  = "lambda_source_code/policy_applier_lambda1_src"
  output_path = "lambda_source_code/archives/policy_applier_lambda1_src.zip"
}

resource "aws_cloudwatch_log_group" "policy_applier_lambda1" {
  name              = "/aws/lambda/${var.cgid}-policy_applier_lambda1"
  retention_in_days = 14
}

resource "aws_lambda_function" "policy_applier_lambda1" {
  depends_on = [
    aws_cloudwatch_log_group.policy_applier_lambda1
  ]

  filename         = data.archive_file.policy_applier_lambda1_zip.output_path
  function_name    = "${var.cgid}-policy_applier_lambda1"
  role             = aws_iam_role.policy_applier_lambda1.arn
  handler          = "main.handler"
  description      = "This function will apply a managed policy to the user of your choice, so long as the database says that it's okay..."
  source_code_hash = filebase64sha256(data.archive_file.policy_applier_lambda1_zip.output_path)
  runtime          = "python3.12"
}
