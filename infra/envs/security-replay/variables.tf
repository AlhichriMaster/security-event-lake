variable "aws_profile" {
  description = "AWS CLI profile (IAM Identity Center) for the security account."
  type        = string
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

variable "data_origin" {
  description = "Replay provenance; set to capture, synthetic, or import when configuring replay."
  type        = string
  default     = "live"

  validation {
    condition     = contains(["live", "capture", "synthetic", "import"], var.data_origin)
    error_message = "data_origin must be live, capture, synthetic, or import."
  }
}
