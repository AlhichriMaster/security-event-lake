# GuardDuty delegated-admin detector, S3 raw export, and sandbox membership
# (docs/plan.md D5, 4.2, #25). Organization auto-enable stays NONE so DEV/PROD
# and future accounts are never auto-enrolled.
resource "aws_guardduty_detector" "main" {
  count = var.guardduty != null ? 1 : 0

  enable                       = true
  finding_publishing_frequency = var.guardduty.finding_publishing_frequency
}

resource "aws_guardduty_organization_configuration" "main" {
  count = var.guardduty != null ? 1 : 0

  detector_id                      = aws_guardduty_detector.main[0].id
  auto_enable_organization_members = "NONE"
}

resource "aws_guardduty_member" "sandbox" {
  count = var.guardduty != null ? 1 : 0

  account_id  = var.guardduty.sandbox_account_id
  detector_id = aws_guardduty_detector.main[0].id
  email       = var.guardduty.sandbox_account_email
  invite      = false

  depends_on = [aws_guardduty_organization_configuration.main]
}

# GuardDuty requires an existing S3 folder prefix before creating a publishing
# destination with a prefix (does not create folder objects on your behalf).
resource "aws_s3_object" "guardduty_prefix" {
  count = var.guardduty != null ? 1 : 0

  bucket     = aws_s3_bucket.raw.id
  key        = "guardduty/"
  content    = ""
  kms_key_id = var.kms_key_arn

  depends_on = [
    aws_s3_bucket_ownership_controls.raw,
    aws_s3_bucket_public_access_block.raw,
    aws_s3_bucket_server_side_encryption_configuration.raw,
  ]
}

resource "aws_guardduty_publishing_destination" "raw" {
  count = var.guardduty != null ? 1 : 0

  detector_id      = aws_guardduty_detector.main[0].id
  destination_arn  = "${aws_s3_bucket.raw.arn}/guardduty"
  destination_type = "S3"
  kms_key_arn      = var.kms_key_arn

  depends_on = [
    aws_s3_bucket_policy.raw,
    aws_s3_bucket_ownership_controls.raw,
    aws_s3_bucket_server_side_encryption_configuration.raw,
    aws_s3_object.guardduty_prefix,
  ]
}
