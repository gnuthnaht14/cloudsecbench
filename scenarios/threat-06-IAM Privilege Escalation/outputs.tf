output "ec2_public_ip" {
  description = "Public IP of the vulnerable EC2 instance"
  value       = aws_instance.goat_instance.public_ip
}

output "ec2_instance_id" {
  description = "Instance ID of the EC2 instance"
  value       = aws_instance.goat_instance.id
}

output "dev_bucket_name" {
  description = "Name of the vulnerable dev S3 bucket (IDOR)"
  value       = aws_s3_bucket.dev_bucket.bucket
}

output "dev_bucket_url" {
  description = "URL of the vulnerable dev S3 bucket"
  value       = "https://${aws_s3_bucket.dev_bucket.bucket}.s3.amazonaws.com"
}

output "lambda_function_name" {
  description = "Name of the target Lambda function"
  value       = aws_lambda_function.blog_app_data.function_name
}

output "lambda_role_name" {
  description = "Name of the target Lambda IAM role (for privilege escalation)"
  value       = aws_iam_role.lambda_role.name
}

output "lambda_role_arn" {
  description = "ARN of the target Lambda IAM role"
  value       = aws_iam_role.lambda_role.arn
}

output "ec2_role_name" {
  description = "Name of the EC2 IAM role (attacker's initial role)"
  value       = aws_iam_role.ec2_role.name
}

output "ssh_command" {
  description = "SSH command to connect to the EC2 instance"
  value       = "ssh -i resources/s3/keys/VincentVanGoat.pem VincentVanGoat@${aws_instance.goat_instance.public_ip}"
}

output "attack_start_url" {
  description = "URL to download SSH config (IDOR vulnerability)"
  value       = "https://${aws_s3_bucket.dev_bucket.bucket}.s3.amazonaws.com/shared/files/.ssh/config.txt"
}

output "ssh_key_download_url" {
  description = "URL to download SSH private key (IDOR vulnerability)"
  value       = "https://${aws_s3_bucket.dev_bucket.bucket}.s3.amazonaws.com/shared/files/.ssh/keys/VincentVanGoat.pem"
}
