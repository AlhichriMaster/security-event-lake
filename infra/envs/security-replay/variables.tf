variable "aws_profile" {
  description = "AWS CLI profile (IAM Identity Center) for the security account."
  type        = string
}

variable "ops_alert_emails" {
  description = "Operational alarm email subscribers; put real addresses only in git-ignored tfvars."
  type        = list(string)
  default     = []
}

variable "alert_emails" {
  description = "Alert email subscribers; null means the ops_alert_emails list. Real addresses only in git-ignored tfvars."
  type        = list(string)
  default     = null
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
