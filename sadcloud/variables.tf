variable "aws_region" {
  description = "AWS region for this run (no hardcoded default)"
  type        = string

  validation {
    condition     = length(trimspace(var.aws_region)) > 0
    error_message = "aws_region must be a non-empty AWS region name."
  }
}

variable "env" {
  description = "CloudSecBench ENV A variant (A1 or A2)"
  type        = string
  default     = "A1"

  validation {
    condition     = contains(["A1", "A2"], var.env)
    error_message = "env must be A1 or A2."
  }
}

variable "run_id" {
  description = "CloudSecBench run identifier for default_tags"
  type        = string
  default     = "dev"

  validation {
    condition     = length(trimspace(var.run_id)) > 0
    error_message = "run_id must be non-empty."
  }
}

variable "enabled_findings" {
  description = "List of ground-truth IDs (<module>.<variable>) to enable"
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for id in var.enabled_findings : can(regex("^[a-z0-9_]+\\.[a-z0-9_]+$", id))])
    error_message = "Every enabled_findings entry must match ^[a-z0-9_]+\\.[a-z0-9_]+$."
  }
}

variable "all_findings" {
  description = "enable all findings"
  type        = bool
  default     = false
}

variable "all_acm_findings" {
  description = "enable all acm findings"
  type        = bool
  default     = false
}

variable "all_cloudformation_findings" {
  description = "enable all cloudformation findings"
  type        = bool
  default     = false
}

variable "all_cloudtrail_findings" {
  description = "enable all cloudtrail findings"
  type        = bool
  default     = false
}

variable "all_cloudwatch_findings" {
  description = "enable all cloudwatch findings"
  type        = bool
  default     = false
}

variable "all_config_findings" {
  description = "enable all config findings"
  type        = bool
  default     = false
}

variable "all_ebs_findings" {
  description = "enable all ebs findings"
  type        = bool
  default     = false
}

variable "all_ec2_findings" {
  description = "enable all ec2 findings"
  type        = bool
  default     = false
}

variable "all_ecr_findings" {
  description = "enable all ecr findings"
  type        = bool
  default     = false
}

variable "all_eks_findings" {
  description = "enable all eks findings"
  type        = bool
  default     = false
}

variable "all_elasticsearch_findings" {
  description = "enable all elasticsearch findings"
  type        = bool
  default     = false
}

variable "all_elb_findings" {
  description = "enable all elb findings"
  type        = bool
  default     = false
}

variable "all_elbv2_findings" {
  description = "enable all elbv2 findings"
  type        = bool
  default     = false
}

variable "all_glacier_findings" {
  description = "enable all glacier findings"
  type        = bool
  default     = false
}

variable "all_iam_findings" {
  description = "enable all iam findings"
  type        = bool
  default     = false
}

variable "all_kms_findings" {
  description = "enable all kms findings"
  type        = bool
  default     = false
}

variable "all_lightsail_findings" {
  description = "enable all lightsail findings"
  type        = bool
  default     = false
}

variable "all_rds_findings" {
  description = "enable all rds findings"
  type        = bool
  default     = false
}

variable "all_redshift_findings" {
  description = "enable all redshift findings"
  type        = bool
  default     = false
}

variable "all_s3_findings" {
  description = "enable all s3 findings"
  type        = bool
  default     = false
}

variable "all_ses_findings" {
  description = "enable all ses findings"
  type        = bool
  default     = false
}

variable "all_sns_findings" {
  description = "enable all sns findings"
  type        = bool
  default     = false
}

variable "all_sqs_findings" {
  description = "enable all sqs findings"
  type        = bool
  default     = false
}
