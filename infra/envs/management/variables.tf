variable "aws_profile" {
  description = "AWS CLI profile (IAM Identity Center) for the management account."
  type        = string
}

variable "region" {
  description = "Management deployment region; the frozen work order permits only us-east-1."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = var.region == "us-east-1"
    error_message = "The management stack and GuardDuty delegation must use us-east-1."
  }
}

variable "enable_guardduty_delegation" {
  description = "Enable GuardDuty delegation in week 3 per decision D5. Designating a delegated administrator may enable GuardDuty in the security account and start its free trial, so leave false until then."
  type        = bool
  default     = false
}

variable "security_account_id" {
  description = "Security member account: region-deny SCP target and delegated administrator."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.security_account_id))
    error_message = "security_account_id must be a 12-digit AWS account ID, never a Root or OU ID."
  }

  validation {
    condition     = var.security_account_id != var.management_account_id
    error_message = "The security account must be a member account, distinct from management."
  }
}

variable "sandbox_account_id" {
  description = "Sandbox member account: SCP target and Stratus Red Team environment."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.sandbox_account_id))
    error_message = "sandbox_account_id must be a 12-digit AWS account ID, never a Root or OU ID."
  }

  validation {
    condition = (
      var.sandbox_account_id != var.management_account_id &&
      var.sandbox_account_id != var.security_account_id
    )
    error_message = "The sandbox account must be distinct from management and security."
  }
}

variable "organization_trail_name" {
  description = "Exact organization trail name to protect, including while owned by management."
  type        = string

  validation {
    condition = (
      can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{1,126}[A-Za-z0-9]$", var.organization_trail_name)) &&
      !can(regex("[._-]{2}", var.organization_trail_name)) &&
      !can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$", var.organization_trail_name))
    )
    error_message = "Use a valid 3-128 character CloudTrail name, without ARN wildcards or an IP address."
  }
}

variable "github_repository" {
  description = "Exact GitHub owner/repository allowed to assume the management plan role."
  type        = string
  default     = "AlhichriMaster/security-event-lake"

  validation {
    condition     = can(regex("^[A-Za-z0-9-]+/[A-Za-z0-9_.-]+$", var.github_repository))
    error_message = "github_repository must be an exact owner/repository slug without wildcards."
  }
}

variable "management_account_id" {
  description = "Account ID of the management account. The provider refuses to run against any other account."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.management_account_id))
    error_message = "management_account_id must be a 12-digit AWS account ID."
  }
}

variable "budget_name" {
  description = "Name of the existing organization cost budget to adopt."
  type        = string
  default     = "My Monthly Cost Budget"
}

variable "budget_limit_usd" {
  description = "Monthly cost budget in USD (overview cost guardrail)."
  type        = string
  default     = "20.0"
}

variable "budget_alert_emails" {
  description = "Email addresses alerted by the budget. Set in the git-ignored terraform.tfvars; never commit real addresses."
  type        = list(string)

  validation {
    condition     = length(var.budget_alert_emails) > 0
    error_message = "At least one budget alert email is required."
  }
}

variable "github_owner_id" {
  description = "Immutable GitHub owner ID used in the OIDC subject."
  type        = string
  default     = "74574079"

  validation {
    condition     = can(regex("^[0-9]+$", var.github_owner_id))
    error_message = "github_owner_id must contain only digits."
  }
}

variable "github_repository_id" {
  description = "Immutable GitHub repository ID used in the OIDC subject."
  type        = string
  default     = "1486410767"

  validation {
    condition     = can(regex("^[0-9]+$", var.github_repository_id))
    error_message = "github_repository_id must contain only digits."
  }
}

variable "iam_snapshot_read_role_name" {
  description = "Cross-account read role assumed by security's daily IAM snapshot Lambda."
  type        = string
  default     = "sec-iam-snapshot-read"

  validation {
    condition     = can(regex("^[A-Za-z0-9_+=,.@-]{1,64}$", var.iam_snapshot_read_role_name))
    error_message = "iam_snapshot_read_role_name must be 1-64 characters using letters, digits, or _+=,.@-."
  }
}

variable "iam_snapshot_lambda_role_name" {
  description = "IAM role name of security's IAM snapshot Lambda allowed to assume the read role."
  type        = string
  default     = "sec-live-iam-snapshot"

  validation {
    condition     = can(regex("^[A-Za-z0-9_+=,.@-]{1,64}$", var.iam_snapshot_lambda_role_name))
    error_message = "iam_snapshot_lambda_role_name must be 1-64 characters using letters, digits, or _+=,.@-."
  }
}
