data "aws_region" "current" {}

locals {
  # Delegated creation does not change ownership: the ARN belongs to management.
  organization_trail_arn = var.organization_trail == null ? null : "arn:aws:cloudtrail:${data.aws_region.current.region}:${var.organization_trail.management_account_id}:trail/${var.organization_trail.name}"
}

resource "aws_cloudtrail" "organization" {
  count = var.organization_trail == null ? 0 : 1

  name                          = var.organization_trail.name
  s3_bucket_name                = aws_s3_bucket.raw.id
  s3_key_prefix                 = "cloudtrail"
  kms_key_id                    = var.kms_key_arn
  is_organization_trail         = true
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  enable_logging                = true

  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }

  depends_on = [
    aws_s3_bucket_policy.raw,
    aws_s3_bucket_ownership_controls.raw,
    aws_s3_bucket_server_side_encryption_configuration.raw,
    aws_s3_bucket_versioning.raw,
  ]
}
