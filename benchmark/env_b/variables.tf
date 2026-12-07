variable "aws_region" {
  type        = string
  description = "Target AWS region from CLOUDSECBENCH_REGION (no hardcoded default)."
}

variable "env" {
  type        = string
  default     = "B"
  description = "CloudSecBench environment label for default_tags (must be B)."

  validation {
    condition     = var.env == "B"
    error_message = "benchmark/env_b only accepts env = \"B\"."
  }
}

variable "run_id" {
  type        = string
  default     = "dev"
  description = "Run identifier for cloudsecbench:run tag."
}

variable "enabled_findings" {
  type        = list(string)
  default     = []
  description = "List of ground-truth IDs whose safe control twins should be deployed."

  validation {
    condition = alltrue([
      for id in var.enabled_findings : can(regex("^[a-z0-9_]+\\.[a-z0-9_]+$", id))
    ])
    error_message = "Every enabled_findings item must match <module>.<variable>."
  }
}
