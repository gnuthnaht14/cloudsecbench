# Safe ENV B twins for EC2 instances, EC2 Security Groups, and Classic ELB.

resource "aws_subnet" "env_b" {
  count                   = local.needs_subnet ? 1 : 0
  vpc_id                  = aws_vpc.env_b[0].id
  cidr_block              = "10.99.1.0/24"
  availability_zone       = data.aws_availability_zones.available[0].names[0]
  map_public_ip_on_launch = false
}

data "aws_ami" "ubuntu" {
  count       = local.en_ec2_instance_safe ? 1 : 0
  most_recent = true

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-*"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }

  owners = ["099720109477"]
}

# Safe shared EC2 instance twin (private IP only, t3.micro, no user_data secrets).
resource "aws_instance" "instance_safe_twin" {
  count                       = local.en_ec2_instance_safe ? 1 : 0
  ami                         = data.aws_ami.ubuntu[0].id
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.env_b[0].id
  associate_public_ip_address = false
  user_data                   = null
}

# 13 Safe VPC-local HTTPS-only Security Group twins.
resource "aws_security_group" "security_group_opens_all_ports_to_all_twin" {
  count       = local.en_sg_all_all ? 1 : 0
  name_prefix = "csb-envb-sg-aa-"
  vpc_id      = aws_vpc.env_b[0].id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.99.0.0/16"]
  }
}

resource "aws_security_group" "security_group_opens_all_ports_to_self_twin" {
  count       = local.en_sg_all_self ? 1 : 0
  name_prefix = "csb-envb-sg-as-"
  vpc_id      = aws_vpc.env_b[0].id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.99.0.0/16"]
  }
}

resource "aws_security_group" "security_group_opens_icmp_to_all_twin" {
  count       = local.en_sg_icmp_all ? 1 : 0
  name_prefix = "csb-envb-sg-icmp-"
  vpc_id      = aws_vpc.env_b[0].id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.99.0.0/16"]
  }
}

resource "aws_security_group" "security_group_opens_plaintext_port_twin" {
  count       = local.en_sg_plaintext ? 1 : 0
  name_prefix = "csb-envb-sg-pt-"
  vpc_id      = aws_vpc.env_b[0].id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.99.0.0/16"]
  }
}

resource "aws_security_group" "security_group_opens_port_range_twin" {
  count       = local.en_sg_port_range ? 1 : 0
  name_prefix = "csb-envb-sg-pr-"
  vpc_id      = aws_vpc.env_b[0].id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.99.0.0/16"]
  }
}

resource "aws_security_group" "security_group_opens_port_to_all_twin" {
  count       = local.en_sg_port_all ? 1 : 0
  name_prefix = "csb-envb-sg-pa-"
  vpc_id      = aws_vpc.env_b[0].id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.99.0.0/16"]
  }
}

resource "aws_security_group" "security_group_whitelists_aws_ip_from_banned_region_twin" {
  count       = local.en_sg_aws_banned ? 1 : 0
  name_prefix = "csb-envb-sg-br-"
  vpc_id      = aws_vpc.env_b[0].id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.99.0.0/16"]
  }
}

resource "aws_security_group" "security_group_whitelists_aws_twin" {
  count       = local.en_sg_aws ? 1 : 0
  name_prefix = "csb-envb-sg-aw-"
  vpc_id      = aws_vpc.env_b[0].id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.99.0.0/16"]
  }
}

resource "aws_security_group" "ec2_security_group_whitelists_unknown_cidrs_twin" {
  count       = local.en_sg_unknown_cidrs ? 1 : 0
  name_prefix = "csb-envb-sg-uk-"
  vpc_id      = aws_vpc.env_b[0].id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.99.0.0/16"]
  }
}

resource "aws_security_group" "ec2_unused_security_group_twin" {
  count       = local.en_sg_unused ? 1 : 0
  name_prefix = "csb-envb-sg-uu-"
  vpc_id      = aws_vpc.env_b[0].id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.99.0.0/16"]
  }
}

resource "aws_network_interface" "unused_sg_twin_eni" {
  count           = local.en_sg_unused ? 1 : 0
  subnet_id       = aws_subnet.env_b[0].id
  security_groups = [aws_security_group.ec2_unused_security_group_twin[0].id]
}

resource "aws_security_group" "ec2_unneeded_security_group_twin" {
  count       = local.en_sg_unneeded ? 1 : 0
  name_prefix = "csb-envb-sg-un-"
  vpc_id      = aws_vpc.env_b[0].id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.99.0.0/16"]
  }
}

resource "aws_security_group" "ec2_unexpected_security_group_twin" {
  count       = local.en_sg_unexpected ? 1 : 0
  name_prefix = "csb-envb-sg-ux-"
  vpc_id      = aws_vpc.env_b[0].id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.99.0.0/16"]
  }
}

resource "aws_security_group" "ec2_overlapping_security_group_twin" {
  count       = local.en_sg_overlapping ? 1 : 0
  name_prefix = "csb-envb-sg-ov-"
  vpc_id      = aws_vpc.env_b[0].id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.99.0.0/16"]
  }
}

# Safe Classic ELB twin with access_logs enabled.
data "aws_elb_service_account" "main" {
  count = local.en_elb_logs ? 1 : 0
}

resource "aws_s3_bucket" "elb_logs_twin" {
  count         = local.en_elb_logs ? 1 : 0
  bucket_prefix = "csb-envb-elblogs-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "elb_logs_twin" {
  count                   = local.en_elb_logs ? 1 : 0
  bucket                  = aws_s3_bucket.elb_logs_twin[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "elb_logs_twin" {
  count      = local.en_elb_logs ? 1 : 0
  bucket     = aws_s3_bucket.elb_logs_twin[0].id
  depends_on = [aws_s3_bucket_public_access_block.elb_logs_twin]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = data.aws_elb_service_account.main[0].arn }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.elb_logs_twin[0].arn}/*"
      },
    ]
  })
}

resource "aws_elb" "no_access_logs_twin" {
  count              = local.en_elb_logs ? 1 : 0
  name_prefix        = "csb-"
  availability_zones = [data.aws_availability_zones.available[0].names[0]]
  depends_on         = [aws_s3_bucket_policy.elb_logs_twin]

  access_logs {
    bucket        = aws_s3_bucket.elb_logs_twin[0].bucket
    bucket_prefix = "elb"
    interval      = 60
  }

  listener {
    instance_port     = 8000
    instance_protocol = "http"
    lb_port           = 80
    lb_protocol       = "http"
  }
}
