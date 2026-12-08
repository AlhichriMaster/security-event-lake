variable "aws_profile" {
  description = "AWS CLI profile (IAM Identity Center) for the security account."
  type        = string
}

variable "ops_alert_emails" {
  description = "Operational alarm email subscribers; put real addresses only in git-ignored tfvars."
  type        = list(string)
  default     = []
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

variable "management_account_id" {
  description = "Management account that owns the organization trail created by security."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.management_account_id))
    error_message = "management_account_id must be a 12-digit AWS account ID."
  }

  validation {
    condition     = var.management_account_id != var.security_account_id
    error_message = "The management account must be distinct from the security account."
  }
}

variable "organization_id" {
  description = "Organization whose management events the trail records."
  type        = string

  validation {
    condition     = can(regex("^o-[a-z0-9]{10,32}$", var.organization_id))
    error_message = "organization_id must be o- followed by 10-32 lowercase letters or digits."
  }
}

variable "organization_trail_name" {
  description = "Organization trail name; also configure management's trail protection with this name."
  type        = string
  default     = "sec-org-trail"

  validation {
    condition = (
      can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{1,126}[A-Za-z0-9]$", var.organization_trail_name)) &&
      !can(regex("[._-]{2}", var.organization_trail_name)) &&
      !can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$", var.organization_trail_name))
    )
    error_message = "Use a valid 3-128 character CloudTrail name, without ARN wildcards or an IP address."
  }
}
