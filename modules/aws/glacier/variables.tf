variable "glacier_public" {
  description = "publicly accessible glacier-style storage (S3 + lifecycle)"
  type        = bool
  default     = false
}

variable "glacier_transition_days" {
  description = "Number of days before objects transition to Glacier storage class"
  type        = number
  default     = 30
}

variable "allow_public_policy" {
  description = "When true, create the public S3 bucket policy and public access block for the glacier bucket. This is the finding itself; set to false only when account-level Block Public Access would reject it."
  type        = bool
  default     = true
}
