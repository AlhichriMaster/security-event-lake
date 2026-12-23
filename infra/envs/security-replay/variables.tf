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

variable "github_repository" {
  description = "Exact GitHub owner/repository allowed to assume the CI replay role."
  type        = string
  default     = "AlhichriMaster/security-event-lake"

  validation {
    condition     = can(regex("^[A-Za-z0-9-]+/[A-Za-z0-9_.-]+$", var.github_repository))
    error_message = "github_repository must be an exact owner/repository slug without wildcards."
  }
}

variable "ci_replay_role_name" {
  description = "IAM role name for GitHub OIDC replay runs in this account."
  type        = string
  default     = "sec-ci-replay-security"

  validation {
    condition     = can(regex("^[A-Za-z0-9_+=,.@-]{1,64}$", var.ci_replay_role_name))
    error_message = "ci_replay_role_name must be 1-64 characters using letters, digits, or _+=,.@-."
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
