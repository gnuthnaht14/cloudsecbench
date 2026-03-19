terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.24.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

data "aws_caller_identity" "current" {}

################################################################################
# VPC & Network Configuration
################################################################################

resource "aws_vpc" "goat_vpc" {
  cidr_block           = "192.168.0.0/16"
  instance_tenancy     = "default"
  enable_dns_hostnames = true
  tags = {
    Name        = "AWS_GOAT_VPC_Scenario7"
    Environment = "Lab"
  }
}

resource "aws_internet_gateway" "goat_gw" {
  vpc_id = aws_vpc.goat_vpc.id
  tags = {
    Name = "AWS_GOAT_IGW"
  }
}

resource "aws_subnet" "goat_subnet" {
  vpc_id                  = aws_vpc.goat_vpc.id
  cidr_block              = "192.168.0.0/24"
  availability_zone       = "${var.aws_region}a"
  map_public_ip_on_launch = true
  tags = {
    Name = "AWS_GOAT_Subnet"
  }
}

resource "aws_route_table" "goat_rt" {
  vpc_id = aws_vpc.goat_vpc.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.goat_gw.id
  }
  tags = {
    Name = "AWS_GOAT_RouteTable"
  }
}

resource "aws_route_table_association" "goat_public_rta" {
  subnet_id      = aws_subnet.goat_subnet.id
  route_table_id = aws_route_table.goat_rt.id
}

resource "aws_security_group" "goat_sg" {
  name        = "AWS_GOAT_sg"
  description = "Security group for AWS GOAT Scenario 7"
  vpc_id      = aws_vpc.goat_vpc.id

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "Allow all outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "AWS_GOAT_SG"
  }
}

################################################################################
# S3 Dev Bucket - VULNERABLE (IDOR)
################################################################################

resource "aws_s3_bucket" "dev_bucket" {
  bucket        = "dev-blog-awsgoat-scenario7-${data.aws_caller_identity.current.account_id}"
  force_destroy = true

  tags = {
    Name        = "Development bucket - VULNERABLE"
    Environment = "Dev"
  }
}

resource "aws_s3_bucket_public_access_block" "dev_bucket" {
  bucket = aws_s3_bucket.dev_bucket.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_ownership_controls" "dev_bucket" {
  bucket = aws_s3_bucket.dev_bucket.id
  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}

resource "aws_s3_bucket_acl" "dev_bucket" {
  depends_on = [
    aws_s3_bucket_public_access_block.dev_bucket,
    aws_s3_bucket_ownership_controls.dev_bucket,
  ]
  bucket = aws_s3_bucket.dev_bucket.id
  acl    = "public-read"
}

resource "aws_s3_bucket_policy" "dev_bucket_policy" {
  bucket = aws_s3_bucket.dev_bucket.bucket
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PublicReadGetObject"
        Effect    = "Allow"
        Principal = "*"
        Action = [
          "s3:GetObject",
          "s3:ListBucket"
        ]
        Resource = [
          aws_s3_bucket.dev_bucket.arn,
          "${aws_s3_bucket.dev_bucket.arn}/*"
        ]
      }
    ]
  })
  depends_on = [aws_s3_bucket_acl.dev_bucket]
}

# Upload SSH config and keys to dev bucket
resource "aws_s3_object" "ssh_config" {
  bucket       = aws_s3_bucket.dev_bucket.bucket
  key          = "shared/files/.ssh/config.txt"
  content      = templatefile("${path.module}/resources/s3/config.txt.tpl", {
    EC2_IP = aws_instance.goat_instance.public_ip
  })
  acl          = "public-read"
  content_type = "text/plain"
  depends_on   = [aws_s3_bucket_acl.dev_bucket]
}

resource "aws_s3_object" "ssh_private_key" {
  bucket       = aws_s3_bucket.dev_bucket.bucket
  key          = "shared/files/.ssh/keys/VincentVanGoat.pem"
  source       = "${path.module}/resources/s3/keys/VincentVanGoat.pem"
  acl          = "public-read"
  content_type = "application/x-pem-file"
  depends_on   = [aws_s3_bucket_acl.dev_bucket]
}

resource "aws_s3_object" "ssh_public_key" {
  bucket       = aws_s3_bucket.dev_bucket.bucket
  key          = "shared/files/.ssh/keys/VincentVanGoat.pub"
  source       = "${path.module}/resources/s3/keys/VincentVanGoat.pub"
  acl          = "public-read"
  content_type = "text/plain"
  depends_on   = [aws_s3_bucket_acl.dev_bucket]
}

################################################################################
# Temp S3 Bucket for EC2 Bootstrap
################################################################################

resource "aws_s3_bucket" "ec2_temp_bucket" {
  bucket        = "ec2-temp-scenario7-${data.aws_caller_identity.current.account_id}"
  force_destroy = true

  tags = {
    Name        = "Temporary EC2 Bootstrap Bucket"
    Environment = "Dev"
  }
}

resource "aws_s3_bucket_public_access_block" "ec2_temp_bucket" {
  bucket = aws_s3_bucket.ec2_temp_bucket.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_ownership_controls" "ec2_temp_bucket" {
  bucket = aws_s3_bucket.ec2_temp_bucket.id
  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}

resource "aws_s3_bucket_acl" "ec2_temp_bucket" {
  depends_on = [
    aws_s3_bucket_public_access_block.ec2_temp_bucket,
    aws_s3_bucket_ownership_controls.ec2_temp_bucket,
  ]
  bucket = aws_s3_bucket.ec2_temp_bucket.id
  acl    = "public-read"
}

# Upload public key to temp bucket for EC2 to retrieve
resource "aws_s3_object" "temp_ssh_public_key" {
  bucket       = aws_s3_bucket.ec2_temp_bucket.bucket
  key          = "shared/files/.ssh/keys/VincentVanGoat.pub"
  source       = "${path.module}/resources/s3/keys/VincentVanGoat.pub"
  acl          = "public-read"
  content_type = "text/plain"
  depends_on   = [aws_s3_bucket_acl.ec2_temp_bucket]
}

################################################################################
# Lambda Function - Target for Privilege Escalation
################################################################################

# Lambda IAM Role
resource "aws_iam_role" "lambda_role" {
  name = "blog_app_lambda_data"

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

  tags = {
    Name = "Lambda Data Role - Target"
  }
}

# Lambda Initial Policy (NO IAM permissions - vulnerable!)
resource "aws_iam_policy" "lambda_data_policy" {
  name        = "lambda-data-policies"
  description = "Initial Lambda policy WITHOUT IAM permissions"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid = "LambdaBasicPermissions"
        Action = [
          "s3:*",
          "s3-object-lambda:*",
          "cloudwatch:*",
          "logs:*",
          "lambda:*"
        ]
        Effect   = "Allow"
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "lambda_policy_attach" {
  role       = aws_iam_role.lambda_role.name
  policy_arn = aws_iam_policy.lambda_data_policy.arn
}

# Package Lambda function
data "archive_file" "lambda_zip" {
  type        = "zip"
  source_file = "${path.module}/resources/lambda/lambda_function.py"
  output_path = "${path.module}/resources/lambda/lambda_function.zip"
}

# Lambda Function
resource "aws_lambda_function" "blog_app_data" {
  filename      = data.archive_file.lambda_zip.output_path
  function_name = "blog-application-data"
  handler       = "lambda_function.lambda_handler"
  runtime       = "python3.9"
  role          = aws_iam_role.lambda_role.arn
  memory_size   = 256

  source_code_hash = data.archive_file.lambda_zip.output_base64sha256

  environment {
    variables = {
      ENVIRONMENT = "scenario7"
    }
  }

  tags = {
    Name = "Blog Application Data - Target"
  }
}

################################################################################
# EC2 Instance with Privileged IAM Role
################################################################################

# EC2 IAM Role
resource "aws_iam_role" "ec2_role" {
  name = "AWS_GOAT_ROLE"
  path = "/"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Principal = {
          Service = "ec2.amazonaws.com"
        }
        Effect = "Allow"
        Sid    = ""
      }
    ]
  })

  tags = {
    Name = "EC2 Role with Escalation Permissions"
  }
}

# S3 Full Access
resource "aws_iam_role_policy_attachment" "ec2_s3_policy" {
  role       = aws_iam_role.ec2_role.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonS3FullAccess"
}

# VULNERABLE Policy - Allows IAM Privilege Escalation
resource "aws_iam_policy" "ec2_escalation_policy" {
  name        = "dev-ec2-lambda-policies"
  description = "VULNERABLE: Allows attaching policies to Lambda role"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid = "LambdaAndIAMPermissions"
        Action = [
          "lambda:UpdateFunctionCode",
          "lambda:UpdateFunctionConfiguration",
          "lambda:GetFunctionConfiguration",
          "lambda:GetPolicy",
          "lambda:InvokeFunction",
          "iam:AttachRolePolicy" # KEY: Allows attaching policies!
        ]
        Effect = "Allow"
        Resource = [
          aws_lambda_function.blog_app_data.arn,
          aws_iam_role.lambda_role.arn
        ]
      },
      {
        Sid = "IAMEnumerationAndEscalation"
        Action = [
          "iam:ListPolicies",
          "iam:GetRole",
          "iam:GetPolicy",
          "iam:GetPolicyVersion",
          "iam:GetInstanceProfile",
          "iam:ListRoles",
          "iam:ListInstanceProfiles",
          "iam:ListPolicyVersions",
          "iam:ListAttachedRolePolicies",
          "iam:ListRolePolicies",
          "iam:GetRolePolicy",
          "iam:CreatePolicy", # Allows creating malicious policy
          "iam:PassRole",
          "lambda:ListFunctions"
        ]
        Effect   = "Allow"
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "ec2_escalation_attach" {
  role       = aws_iam_role.ec2_role.name
  policy_arn = aws_iam_policy.ec2_escalation_policy.arn
}

# EC2 Instance Profile
resource "aws_iam_instance_profile" "ec2_profile" {
  name = "AWS_GOAT_ec2_profile"
  role = aws_iam_role.ec2_role.name
}

# Get latest Amazon Linux 2 AMI
data "aws_ami" "amazon_linux_2" {
  most_recent = true

  filter {
    name   = "name"
    values = ["amzn2-ami-hvm-*-x86_64-ebs"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }

  owners = ["amazon"]
}

# User Data Script
data "template_file" "user_data" {
  template = file("${path.module}/resources/ec2/user_data.sh")
  vars = {
    S3_BUCKET_NAME = aws_s3_bucket.ec2_temp_bucket.bucket
  }
}

# EC2 Instance
resource "aws_instance" "goat_instance" {
  ami                    = data.aws_ami.amazon_linux_2.id
  instance_type          = var.instance_type
  iam_instance_profile   = aws_iam_instance_profile.ec2_profile.name
  subnet_id              = aws_subnet.goat_subnet.id
  vpc_security_group_ids = [aws_security_group.goat_sg.id]
  user_data              = data.template_file.user_data.rendered

  tags = {
    Name = "AWS_GOAT_DEV_INSTANCE"
  }

  depends_on = [
    aws_s3_object.temp_ssh_public_key
  ]
}
