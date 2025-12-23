# 1. Tạo Role trước
resource "aws_iam_role" "main" {
  name  = var.name
  count = var.stack_with_role ? 1 : 0

  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Action": "sts:AssumeRole",
      "Principal": {
        "Service": "cloudformation.amazonaws.com"
      },
      "Effect": "Allow",
      "Sid": ""
    }
  ]
}
EOF
}

# 2. Gắn quyền cho Role
resource "aws_iam_role_policy" "main" {
  name  = var.name
  role  = aws_iam_role.main[0].id
  count = var.stack_with_role ? 1 : 0

  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Action": [
        "s3:*"
      ],
      "Effect": "Allow",
      "Resource": "*"
    }
  ]
}
EOF
}

# 3. --- THÊM MỚI: Đồng hồ đếm ngược ---
# Mục đích: Đợi 30 giây sau khi Role + Policy tạo xong để AWS kịp đồng bộ quyền
resource "time_sleep" "wait_for_iam_propagation" {
  create_duration = "30s"
  
  # Chỉ tạo bộ đếm giờ nếu biến stack_with_role = true
  count = var.stack_with_role ? 1 : 0

  depends_on = [
    aws_iam_role.main,
    aws_iam_role_policy.main
  ]
}

# 4. Tạo Stack (Sửa lại depends_on)
resource "aws_cloudformation_stack" "main" {
  name = var.name

  template_body = file("${path.root}/static/S3_Website_Bucket.yaml")
  iam_role_arn  = aws_iam_role.main[0].arn
  count         = var.stack_with_role ? 1 : 0

  # QUAN TRỌNG: Phụ thuộc vào cái đồng hồ, chứ không phụ thuộc trực tiếp vào Role nữa
  depends_on = [
    time_sleep.wait_for_iam_propagation
  ]
}

# 5. Stack Secret (Giữ nguyên, không liên quan đến Role trên)
resource "aws_cloudformation_stack" "secret" {
  name = "sadcloud-secret-stack"

  template_body = file("${path.root}/static/Secret_Output.yaml")
  count         = var.stack_with_secret_output ? 1 : 0
}