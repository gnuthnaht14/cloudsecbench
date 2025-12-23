# all_ec2_findings        = true  # Tắt vì lỗi AMI
all_acm_findings        = false # Tắt vì cần domain thật - timeout 5 phút
# all_ses_findings        = true  # Cũng cần domain thật
# all_s3_findings         = true  # Tắt vì Block Public Access

# Giữ các dịch vụ an toàn, không cần public:
# all_iam_findings        = true
# all_cloudtrail_findings = true
# all_kms_findings        = true
# all_config_findings     = true
# all_cloudwatch_findings = true
# all_sns_findings        = true
# all_sqs_findings        = true

# all_cloudformation_findings = true # da fix nho delay
# Muốn domain ES tạo mà không tạo policy open-access

all_elasticsearch_findings = true

all_redshift_findings       = false # Lỗi instance type + $180-500/tháng (ĐẮT NHẤT!)
all_eks_findings            = true 
# all_lightsail_findings = true  # Dễ nhất, test trước
# all_rds_findings       = true  # Sau khi fix version, lỗi version

# Dịch vụ tự bổ sung thêm (đã chạy được hết)
# all_ebs_findings            = true   
# all_ecr_findings            = true   
# all_glacier_findings        = true   
# all_elb_findings             = true   
# all_elbv2_findings          = true


#Mấy cái dịch vụ mới của aws mà sadcloud ko có thì sao nhỉ
#Lambda: Tương đối dễ (function + public policy)
#DynamoDB: Trung bình (table + encryption disabled)
#CloudFront: Khó (phức tạp, nhiều config, tốn tiền)