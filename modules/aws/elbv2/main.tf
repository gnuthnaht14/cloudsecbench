data "aws_caller_identity" "current" {}

resource "aws_s3_bucket" "access_logging" {
  bucket_prefix = var.name
  force_destroy = true

  # Keep the logging bucket whenever the load balancer itself is created; the
  # `aws_lb` block below indexes it unconditionally.
  count = (var.older_ssl_policy || var.no_access_logs || var.no_deletion_protection) ? 1 : 0
}

# ALB access logging only works if the bucket policy grants the ELB log
# delivery service permission to write. Without this, enabling access logs
# (i.e. disabling the `no_access_logs` finding) fails with AccessDenied.
resource "aws_s3_bucket_policy" "access_logging" {
  count  = (var.older_ssl_policy || var.no_access_logs || var.no_deletion_protection) ? 1 : 0
  bucket = aws_s3_bucket.access_logging[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "logdelivery.elasticloadbalancing.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource  = "${aws_s3_bucket.access_logging[0].arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
    }]
  })
}

resource "aws_lb" "main" {
  load_balancer_type         = "application"
  enable_deletion_protection = !var.no_deletion_protection
  subnets                    = ["${var.main_subnet_id}", "${var.secondary_subnet_id}"]

  access_logs {
    bucket  = aws_s3_bucket.access_logging[0].bucket
    enabled = !var.no_access_logs
  }

  count = (var.older_ssl_policy || var.no_access_logs || var.no_deletion_protection) ? 1 : 0

  depends_on = [aws_s3_bucket_policy.access_logging]
}

resource "aws_lb_target_group" "main" {
  port     = 80
  protocol = "HTTP"
  vpc_id   = var.vpc_id

  count = var.older_ssl_policy ? 1 : 0
}

resource "aws_iam_server_certificate" "main" {
  # IAM server certificate names are account-global; a fixed name makes a
  # second deployment (or a redeploy after a failed destroy) collide.
  name_prefix = "my_new_cert_"
  certificate_body = file(
    "${path.root}/static/example.crt.pem",
  )
  private_key = file(
    "${path.root}/static/example.key.pem",
  )
  lifecycle {
    create_before_destroy = true
  }
  count = var.older_ssl_policy ? 1 : 0
}

resource "aws_lb_listener" "main" {
  load_balancer_arn = aws_lb.main[0].arn
  port              = "443"
  protocol          = "HTTPS"
  ssl_policy        = var.older_ssl_policy ? "ELBSecurityPolicy-TLS-1-0-2015-04" : "ELBSecurityPolicy-TLS-1-2-Ext-2018-06"
  certificate_arn   = aws_iam_server_certificate.main[0].arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.main[0].arn
  }

  count = var.older_ssl_policy ? 1 : 0
}
