data "aws_availability_zones" "available" {
  state = "available"
}

resource "aws_elb" "main" {
  name = var.name
  # Derive the AZ from the provider region instead of hardcoding us-east-1a.
  availability_zones = [data.aws_availability_zones.available.names[0]]
  count              = var.no_access_logs ? 1 : 0

  dynamic "access_logs" {
    for_each = var.no_access_logs == true ? [] : list(var.no_access_logs)

    content {
      bucket        = "foo"
      bucket_prefix = "bar"
      interval      = 60
    }
  }

  listener {
    instance_port     = 8000
    instance_protocol = "http"
    lb_port           = 80
    lb_protocol       = "http"
  }
}
