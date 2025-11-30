all_ec2_findings        = true  # Tắt vì lỗi AMI
all_acm_findings        = false  # Tắt vì cần domain thật - timeout 5 phút
all_ses_findings        = true  # Cũng cần domain thật
all_s3_findings         = true  # Tắt vì Block Public Access

# Giữ các dịch vụ an toàn, không cần public:
all_iam_findings        = true
all_cloudtrail_findings = true
all_kms_findings        = true
all_config_findings     = true
all_cloudwatch_findings = true
all_sns_findings        = true
all_sqs_findings        = true

all_cloudformation_findings = false  # Tắt vì CloudFormation stack lỗi rollback
all_elasticsearch_findings  = false
all_rds_findings            = false
all_redshift_findings       = false
all_elbv2_findings          = false
all_eks_findings            = false
all_lightsail_findings      = false