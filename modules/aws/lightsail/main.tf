data "aws_availability_zones" "available" {
  state = "available"
}

resource "aws_lightsail_instance" "main" {
  name = "sadcloud_lightsail"
  # Derive the AZ from the provider region instead of hardcoding us-east-1a.
  availability_zone = data.aws_availability_zones.available.names[0]
  #Upgrade to latest Amazon Linux 2023  
  blueprint_id = "amazon_linux_2023"
  bundle_id    = "nano_2_0"

  count = var.lightsail_in_use ? 1 : 0
}
