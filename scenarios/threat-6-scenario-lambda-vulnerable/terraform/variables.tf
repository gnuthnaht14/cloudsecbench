variable "profile" {
  description = "AWS CLI profile used by the destroy-time cleanup hook. Leave empty to use the default credential chain."
  type        = string
  default     = ""
}

variable "region" {
  description = "The AWS region to deploy resources to."
  default     = "us-east-1"
  type        = string
}

variable "cgid" {
  description = "CGID variable for unique naming."
  type        = string
}

variable "stack-name" {
  description = "Name of the stack."
  default     = "cloud"
  type        = string
}

variable "scenario-name" {
  description = "Name of the scenario."
  default     = "vulnerable-lambda"
  type        = string
}
