variable "landing_retention_days" {
  description = "Days to retain current landing objects."
  type        = number
  default     = 30
}

variable "normaliser_log_retention_days" {
  description = "Days to retain normaliser Lambda logs."
  type        = number
  default     = 30
}

variable "normaliser_memory_mb" {
  description = "Normaliser Lambda memory in MB."
  type        = number
  default     = 512
}

variable "normaliser_timeout_seconds" {
  description = "Normaliser Lambda timeout; the queue visibility must be at least six times this."
  type        = number
  default     = 60

  validation {
    condition     = 6 * var.normaliser_timeout_seconds <= var.raw_queue_visibility_timeout_seconds
    error_message = "raw_queue_visibility_timeout_seconds must be at least 6 * normaliser_timeout_seconds."
  }
}

variable "normaliser_layer_arns" {
  description = "Normaliser layers; default is AWS's public SDK for pandas 3.18.0 (pyarrow included)."
  type        = list(string)
  default     = ["arn:aws:lambda:us-east-1:336392948345:layer:AWSSDKPandas-Python313-Arm64:17"]
}

variable "name_prefix" {
  description = "Prefix for every resource name."
  type        = string
  default     = "sec"
}

variable "raw_queue_visibility_timeout_seconds" {
  description = "Raw queue visibility timeout in seconds; at least 6× the normaliser Lambda timeout."
  type        = number
  default     = 360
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

variable "env" {
  description = "Deployment this lake serves (docs/plan.md ADR-5)."
  type        = string

  validation {
    condition     = contains(["live", "replay"], var.env)
    error_message = "env must be \"live\" or \"replay\"."
  }
}

variable "kms_key_arn" {
  description = "Platform KMS key ARN for raw objects and CloudTrail logs."
  type        = string
}

variable "raw_noncurrent_version_retention_days" {
  description = "Days to retain noncurrent raw object versions; current objects never expire."
  type        = number
  default     = 30

  validation {
    condition = (
      var.raw_noncurrent_version_retention_days >= 1 &&
      floor(var.raw_noncurrent_version_retention_days) == var.raw_noncurrent_version_retention_days
    )
    error_message = "raw_noncurrent_version_retention_days must be a positive whole number."
  }
}

variable "force_destroy" {
  description = "Allow destroying non-empty buckets. Only for disposable environments (replay)."
  type        = bool
  default     = false
}

variable "organization_trail" {
  description = "Organization trail created by the delegated administrator, owned by management. Leave null for replay."
  type = object({
    name                  = string
    management_account_id = string
    organization_id       = string
  })
  default = null

  validation {
    condition     = var.organization_trail == null ? true : can(regex("^[0-9]{12}$", var.organization_trail.management_account_id))
    error_message = "organization_trail.management_account_id must be a 12-digit AWS account ID."
  }

  validation {
    condition     = var.organization_trail == null ? true : can(regex("^o-[a-z0-9]{10,32}$", var.organization_trail.organization_id))
    error_message = "organization_trail.organization_id must be o- followed by 10-32 lowercase letters or digits."
  }

  validation {
    condition = var.organization_trail == null ? true : (
      can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{1,126}[A-Za-z0-9]$", var.organization_trail.name)) &&
      !can(regex("[._-]{2}", var.organization_trail.name)) &&
      !can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$", var.organization_trail.name))
    )
    error_message = "Use a valid 3-128 character CloudTrail name, without ARN wildcards or an IP address."
  }
}

variable "data_origin" {
  description = "Provenance label for every normalised row and receipt."
  type        = string
  default     = "live"

  validation {
    condition     = contains(["live", "capture", "synthetic", "import"], var.data_origin)
    error_message = "data_origin must be live, capture, synthetic, or import."
  }
}

variable "enable_merge" {
  description = "Enable the staging merge and cycle resources; enabled in security-live (#16) and security-replay (#22)."
  type        = bool
  default     = false
}

variable "writer_workgroup" {
  description = "Platform Athena writer workgroup name, required when merge is enabled."
  type        = string
  default     = ""
}

variable "platform_bucket" {
  description = "Platform bucket name for staged warehouse and writer results."
  type        = string
  default     = ""
}

variable "run_log_table" {
  description = "Fully qualified platform ops run_log table name."
  type        = string
  default     = ""
}

variable "merge_initial_start" {
  description = "UTC arrival-window start for the first merge without a marker."
  type        = string
  default     = "2026-12-13T00:00:00Z"
  validation {
    condition     = can(formatdate("YYYY-MM-DD", var.merge_initial_start))
    error_message = "merge_initial_start must be an RFC3339 timestamp."
  }
}

variable "state_deletion_protection_enabled" {
  description = "Protect the live state table from deletion."
  type        = bool
  default     = true
}
variable "cycle_schedule_enabled" {
  description = "Enable the five-minute cycle schedule and missing-success alarm."
  type        = bool
  default     = false
}

variable "detection_horizon_hours" {
  description = "Detection horizon H: each cycle re-evaluates anchors from slot - H to slot (plan D7)."
  type        = number
  default     = 24
  validation {
    condition     = var.detection_horizon_hours >= 1 && var.detection_horizon_hours <= 168 && floor(var.detection_horizon_hours) == var.detection_horizon_hours
    error_message = "detection_horizon_hours must be a whole number of hours from 1 to 168."
  }
}

variable "guardduty" {
  description = "GuardDuty delegated administrator detector, S3 raw export, and sandbox member (#25). Null disables GuardDuty."
  type = object({
    sandbox_account_id           = string
    sandbox_account_email        = string
    finding_publishing_frequency = optional(string, "FIFTEEN_MINUTES")
  })
  default = null

  validation {
    condition     = var.guardduty == null ? true : can(regex("^[0-9]{12}$", var.guardduty.sandbox_account_id))
    error_message = "guardduty.sandbox_account_id must be a 12-digit AWS account ID."
  }

  validation {
    condition     = var.guardduty == null ? true : can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.guardduty.sandbox_account_email))
    error_message = "guardduty.sandbox_account_email must be a valid email address."
  }

  validation {
    condition = (
      var.guardduty == null
      ? true
      : contains(["FIFTEEN_MINUTES", "ONE_HOUR", "SIX_HOURS"], var.guardduty.finding_publishing_frequency)
    )
    error_message = "guardduty.finding_publishing_frequency must be FIFTEEN_MINUTES, ONE_HOUR, or SIX_HOURS."
  }
}

variable "enable_iam_snapshot" {
  description = "Enable the daily cross-account IAM inventory snapshot Lambda, error alarm, and IAM role (#26)."
  type        = bool
  default     = false
}

variable "iam_snapshot_schedule_enabled" {
  description = "Enable the daily EventBridge schedule for the IAM snapshot Lambda."
  type        = bool
  default     = false
}

variable "iam_snapshot_schedule_expression" {
  description = "EventBridge schedule expression for the IAM snapshot Lambda (default daily at 00:15 UTC)."
  type        = string
  default     = "cron(15 0 * * ? *)"

  validation {
    condition     = can(regex("^(rate|cron)\\(.+\\)$", var.iam_snapshot_schedule_expression))
    error_message = "iam_snapshot_schedule_expression must be a valid EventBridge rate(...) or cron(...) expression."
  }
}

variable "iam_snapshot_target_accounts" {
  description = "Target AWS accounts and optional cross-account read role ARNs inventoried by the IAM snapshot Lambda."
  type = list(object({
    account_id = string
    role_arn   = optional(string)
  }))
  default = []

  validation {
    condition     = alltrue([for target in var.iam_snapshot_target_accounts : can(regex("^[0-9]{12}$", target.account_id))])
    error_message = "Every iam_snapshot_target_accounts account_id must be a 12-digit AWS account ID."
  }

  validation {
    condition = (
      length(distinct([for target in var.iam_snapshot_target_accounts : target.account_id])) ==
      length(var.iam_snapshot_target_accounts)
    )
    error_message = "iam_snapshot_target_accounts account_id values must be unique."
  }

  validation {
    condition = alltrue([
      for target in var.iam_snapshot_target_accounts :
      target.role_arn == null ? true : (
        can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/.+$", target.role_arn)) &&
        split(":", target.role_arn)[4] == target.account_id
      )
    ])
    error_message = "Every non-null role_arn in iam_snapshot_target_accounts must be an IAM role ARN belonging to that account_id."
  }

  validation {
    condition     = !var.enable_iam_snapshot || length(var.iam_snapshot_target_accounts) > 0
    error_message = "iam_snapshot_target_accounts must be non-empty when enable_iam_snapshot is true."
  }
}

variable "enable_geoip_refresh" {
  description = "Enable the weekly MaxMind GeoLite2 CSV refresh Lambda, Secrets Manager secret, and error alarm (#27)."
  type        = bool
  default     = false
}

variable "geoip_refresh_schedule_enabled" {
  description = "Enable the weekly EventBridge schedule for the GeoLite2 refresh Lambda."
  type        = bool
  default     = false
}

variable "geoip_refresh_schedule_expression" {
  description = "EventBridge schedule expression for the GeoLite2 refresh Lambda (default weekly Wednesday 04:00 UTC)."
  type        = string
  default     = "cron(0 4 ? * WED *)"

  validation {
    condition     = can(regex("^(rate|cron)\\(.+\\)$", var.geoip_refresh_schedule_expression))
    error_message = "geoip_refresh_schedule_expression must be a valid EventBridge rate(...) or cron(...) expression."
  }
}

variable "enable_dbt_job" {
  description = "Enable the daily dbt container Lambda, ECR repository, and Step Functions state machine (#32)."
  type        = bool
  default     = false

  validation {
    condition     = !var.enable_dbt_job || var.enable_merge
    error_message = "enable_merge must be true when enable_dbt_job is true (required for STATE baseline markers)."
  }
}

variable "dbt_workgroup" {
  description = "Dedicated Athena workgroup name for dbt runs, required when enable_dbt_job is true."
  type        = string
  default     = ""

  validation {
    condition     = !var.enable_dbt_job || length(var.dbt_workgroup) > 0
    error_message = "dbt_workgroup must be set when enable_dbt_job is true."
  }
}

variable "dbt_schedule_enabled" {
  description = "Enable the daily EventBridge schedule for the Step Functions dbt job (true in live, false in replay)."
  type        = bool
  default     = false
}

variable "dbt_schedule_expression" {
  description = "EventBridge schedule expression for the daily dbt job (default 05:00 UTC daily, after IAM snapshot and GeoIP refresh)."
  type        = string
  default     = "cron(0 5 * * ? *)"

  validation {
    condition     = can(regex("^(rate|cron)\\(.+\\)$", var.dbt_schedule_expression))
    error_message = "dbt_schedule_expression must be a valid EventBridge rate(...) or cron(...) expression."
  }
}

variable "dbt_image_tag" {
  description = "Docker image tag in the dbt ECR repository."
  type        = string
  default     = "latest"

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]{1,128}$", var.dbt_image_tag))
    error_message = "dbt_image_tag must be 1-128 characters using letters, digits, '.', '_', or '-'."
  }
}

variable "dbt_memory_mb" {
  description = "Memory limit in MB for the daily dbt container Lambda."
  type        = number
  default     = 1024
}

variable "dbt_timeout_seconds" {
  description = "Timeout in seconds for each daily dbt container Lambda invocation."
  type        = number
  default     = 900
}
