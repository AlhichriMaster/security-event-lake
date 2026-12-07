variable "aws_profile" {
  description = "AWS CLI profile (IAM Identity Center) for the management account."
  type        = string
}

variable "region" {
  description = "Home region for the lake (decision D2)."
  type        = string
}

variable "management_account_id" {
  description = "Account ID of the management account. The provider refuses to run against any other account."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.management_account_id))
    error_message = "management_account_id must be a 12-digit AWS account ID."
  }
}
