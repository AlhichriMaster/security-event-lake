variable "aws_profile" {
  description = "AWS CLI profile (IAM Identity Center) for the sandbox account."
  type        = string
}

variable "region" {
  description = "Home region for the lake (decision D2)."
  type        = string
}

variable "sandbox_account_id" {
  description = "Account ID of the sandbox account. The provider refuses to run against any other account."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.sandbox_account_id))
    error_message = "sandbox_account_id must be a 12-digit AWS account ID."
  }
}

variable "stratus_runner_role_name" {
  description = "IAM role name for Stratus Red Team runs in the sandbox account."
  type        = string
  default     = "sec-stratus-runner"

  validation {
    condition     = can(regex("^[A-Za-z0-9_+=,.@-]{1,64}$", var.stratus_runner_role_name))
    error_message = "stratus_runner_role_name must be 1–64 characters using letters, digits, or _+=,.@-."
  }
}

variable "sso_admin_role_name_pattern" {
  description = "IAM Identity Center admin role name pattern trusted to assume the runner role."
  type        = string
  default     = "AWSReservedSSO_AdministratorAccess_*"

  validation {
    condition     = can(regex("^AWSReservedSSO_[A-Za-z0-9_+=,.@-]+\\*?$", var.sso_admin_role_name_pattern))
    error_message = "sso_admin_role_name_pattern must start with AWSReservedSSO_, followed by role name characters (letters, digits, or _+=,.@-), with at most one trailing * and no /."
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
  default     = "sec-ci-plan-sandbox"

  validation {
    condition     = can(regex("^[A-Za-z0-9_+=,.@-]{1,64}$", var.ci_plan_role_name))
    error_message = "ci_plan_role_name must be 1-64 characters using letters, digits, or _+=,.@-."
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

variable "security_account_id" {
  description = "Security account ID allowed to assume the cross-account IAM snapshot read role. Null disables the role."
  type        = string
  default     = null

  validation {
    condition     = var.security_account_id == null ? true : can(regex("^[0-9]{12}$", var.security_account_id))
    error_message = "security_account_id must be null or a 12-digit AWS account ID."
  }

  validation {
    condition     = var.security_account_id == null ? true : var.security_account_id != var.sandbox_account_id
    error_message = "security_account_id must be distinct from sandbox_account_id."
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

variable "normal_activity_enabled" {
  description = "Create the sandbox normal-activity Lambda and its execution role."
  type        = bool
  default     = true
}

variable "normal_activity_function_name" {
  description = "Name of the normal-activity Lambda and its execution role."
  type        = string
  default     = "sec-sandbox-normal-activity"

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{1,55}$", var.normal_activity_function_name))
    error_message = "normal_activity_function_name must be 1-55 letters, digits, underscores or hyphens so the -schedule rule stays within 64 characters."
  }
}

variable "normal_activity_schedule_enabled" {
  description = "Run normal activity on a schedule during measurement."
  type        = bool
  default     = true
}

variable "normal_activity_schedule_expression" {
  description = "EventBridge schedule for routine sandbox activity."
  type        = string
  default     = "rate(15 minutes)"

  validation {
    condition     = can(regex("^(rate|cron)\\(.+\\)$", var.normal_activity_schedule_expression))
    error_message = "normal_activity_schedule_expression must be a rate(...) or cron(...) expression."
  }
}

variable "normal_activity_log_retention_days" {
  description = "Days to retain normal-activity Lambda logs."
  type        = number
  default     = 30

  validation {
    condition = contains(
      [1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653],
      var.normal_activity_log_retention_days
    )
    error_message = "normal_activity_log_retention_days must be a supported CloudWatch Logs retention period."
  }
}

variable "normal_activity_reserved_concurrency" {
  description = "Optional reserved concurrency for the normal-activity Lambda. Null leaves unreserved concurrency untouched for accounts with the default 10-execution quota."
  type        = number
  default     = null

  validation {
    condition = (
      var.normal_activity_reserved_concurrency == null
      ? true
      : (
        var.normal_activity_reserved_concurrency >= 1 &&
        floor(var.normal_activity_reserved_concurrency) == var.normal_activity_reserved_concurrency
      )
    )
    error_message = "normal_activity_reserved_concurrency must be null or a positive whole number."
  }
}
