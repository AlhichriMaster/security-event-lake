variable "aws_profile" {
  description = "AWS CLI profile (IAM Identity Center) for the security account."
  type        = string
}

variable "region" {
  description = "Home region for the lake (decision D2)."
  type        = string
}

variable "security_account_id" {
  description = "Account ID of the security account. The provider refuses to run against any other account."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.security_account_id))
    error_message = "security_account_id must be a 12-digit AWS account ID."
  }
}

variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
  default     = "sec"
}

variable "noncurrent_version_retention_days" {
  description = "Days to keep old state versions before they expire."
  type        = number
  default     = 90
}
