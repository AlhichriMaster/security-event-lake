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

variable "github_repository" {
  description = "Exact GitHub owner/repository allowed to assume the CI plan role."
  type        = string
  default     = "AlhichriMaster/security-event-lake"

  validation {
    condition     = can(regex("^[A-Za-z0-9-]+/[A-Za-z0-9_.-]+$", var.github_repository))
    error_message = "github_repository must be an exact owner/repository slug without wildcards."
  }
}

variable "ci_plan_role_name" {
  description = "IAM role name for GitHub OIDC Terraform plans in this account."
  type        = string
  default     = "sec-ci-plan-security"

  validation {
    condition     = can(regex("^[A-Za-z0-9_+=,.@-]{1,64}$", var.ci_plan_role_name))
    error_message = "ci_plan_role_name must be 1-64 characters using letters, digits, or _+=,.@-."
  }
}

variable "ci_rules_role_name" {
  description = "IAM role name for GitHub OIDC rule fixture runs on Athena (make rules-athena)."
  type        = string
  default     = "sec-ci-rules-security"

  validation {
    condition     = can(regex("^[A-Za-z0-9_+=,.@-]{1,64}$", var.ci_rules_role_name))
    error_message = "ci_rules_role_name must be 1-64 characters using letters, digits, or _+=,.@-."
  }
}

variable "state_bucket_name" {
  description = "Existing security-account state bucket; the only objects the CI plan role may read."
  type        = string

  validation {
    condition = (
      length(var.state_bucket_name) <= 63 &&
      can(regex("^sec-tfstate-[a-z0-9]([a-z0-9.-]*[a-z0-9])?$", var.state_bucket_name)) &&
      !can(regex("\\.\\.", var.state_bucket_name)) &&
      !can(regex("(-s3alias|--ol-s3|\\.mrap|--x-s3|--table-s3)$", var.state_bucket_name))
    )
    error_message = "state_bucket_name must be a valid S3 bucket name starting with sec-tfstate-."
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

variable "enable_guardduty" {
  description = "Enable the delegated GuardDuty detector, S3 export, and sandbox membership in week 3 (D5, #25)."
  type        = bool
  default     = false
}

variable "sandbox_account_id" {
  description = "Sandbox member account ID enrolled in GuardDuty when enable_guardduty is true."
  type        = string
  default     = null

  validation {
    condition     = var.sandbox_account_id == null || can(regex("^[0-9]{12}$", var.sandbox_account_id))
    error_message = "sandbox_account_id must be null or a 12-digit AWS account ID."
  }

  validation {
    condition = (
      var.sandbox_account_id == null ||
      (var.sandbox_account_id != var.security_account_id && var.sandbox_account_id != var.management_account_id)
    )
    error_message = "sandbox_account_id must be distinct from security_account_id and management_account_id."
  }

  validation {
    condition     = !var.enable_guardduty || var.sandbox_account_id != null
    error_message = "sandbox_account_id must be set when enable_guardduty is true."
  }
}

variable "sandbox_account_email" {
  description = "Root email address for the sandbox member account when enable_guardduty is true."
  type        = string
  default     = null

  validation {
    condition     = var.sandbox_account_email == null || can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.sandbox_account_email))
    error_message = "sandbox_account_email must be null or a valid email address."
  }

  validation {
    condition     = !var.enable_guardduty || var.sandbox_account_email != null
    error_message = "sandbox_account_email must be set when enable_guardduty is true."
  }
}

variable "enable_iam_snapshot" {
  description = "Enable the daily cross-account IAM snapshot Lambda and schedule (#26)."
  type        = bool
  default     = false

  validation {
    condition     = !var.enable_iam_snapshot || var.sandbox_account_id != null
    error_message = "sandbox_account_id must be set when enable_iam_snapshot is true."
  }
}

variable "iam_snapshot_read_role_name" {
  description = "Cross-account IAM read role name deployed in management and sandbox."
  type        = string
  default     = "sec-iam-snapshot-read"

  validation {
    condition     = can(regex("^[A-Za-z0-9_+=,.@-]{1,64}$", var.iam_snapshot_read_role_name))
    error_message = "iam_snapshot_read_role_name must be 1-64 characters using letters, digits, or _+=,.@-."
  }
}

variable "enable_geoip_refresh" {
  description = "Enable the weekly MaxMind GeoLite2 CSV refresh Lambda, Secrets Manager secret, and schedule (#27)."
  type        = bool
  default     = true
}
