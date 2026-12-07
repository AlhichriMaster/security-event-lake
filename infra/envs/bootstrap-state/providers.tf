provider "aws" {
  profile             = var.aws_profile
  region              = var.region
  allowed_account_ids = [var.security_account_id]

  default_tags {
    tags = {
      project    = "security-event-lake"
      managed_by = "terraform"
      stack      = "bootstrap-state"
    }
  }
}
