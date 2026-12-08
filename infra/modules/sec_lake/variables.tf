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
