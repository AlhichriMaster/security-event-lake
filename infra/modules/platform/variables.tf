variable "name_prefix" {
  description = "Prefix for every resource name."
  type        = string
  default     = "sec"
}

variable "env" {
  description = "Deployment this platform serves (docs/plan.md ADR-5)."
  type        = string

  validation {
    condition     = contains(["live", "replay"], var.env)
    error_message = "env must be \"live\" or \"replay\"."
  }
}

variable "writer_scan_limit_bytes" {
  description = "Per-query scan limit for the writer workgroup (merges, rules, projections)."
  type        = number
  default     = 5368709120 # 5 GiB

  validation {
    condition     = var.writer_scan_limit_bytes >= 10485760
    error_message = "Athena's minimum per-query limit is 10 MB."
  }
}

variable "reader_scan_limit_bytes" {
  description = "Per-query scan limit for the reader workgroup (dashboards, ad-hoc queries)."
  type        = number
  default     = 1073741824 # 1 GiB

  validation {
    condition     = var.reader_scan_limit_bytes >= 10485760
    error_message = "Athena's minimum per-query limit is 10 MB."
  }
}

variable "ci_scan_limit_bytes" {
  description = "Per-query scan limit for the CI workgroup (rule fixture tables only)."
  type        = number
  default     = 104857600 # 100 MiB

  validation {
    condition     = var.ci_scan_limit_bytes >= 10485760
    error_message = "Athena's minimum per-query limit is 10 MB."
  }
}

variable "dbt_scan_limit_bytes" {
  description = "Per-query scan limit for the dedicated dbt workgroup (curated models and tests)."
  type        = number
  default     = 5368709120 # 5 GiB

  validation {
    condition     = var.dbt_scan_limit_bytes >= 10485760
    error_message = "Athena's minimum per-query limit is 10 MB."
  }
}

variable "athena_results_retention_days" {
  description = "Days to keep Athena query result files."
  type        = number
  default     = 7
}

variable "additional_kms_policy_documents" {
  description = "Extra KMS key policy documents (JSON) merged into the key policy, e.g. CloudTrail or GuardDuty service access added by other stacks."
  type        = list(string)
  default     = []
}

variable "force_destroy" {
  description = "Allow destroying non-empty buckets and workgroups. Only for disposable environments (replay)."
  type        = bool
  default     = false
}
