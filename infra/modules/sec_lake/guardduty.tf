locals {
  guardduty_disabled_features = toset([
    "S3_DATA_EVENTS",
    "EKS_AUDIT_LOGS",
    "RDS_LOGIN_EVENTS",
    "LAMBDA_NETWORK_LOGS",
    "EBS_MALWARE_PROTECTION",
    "RUNTIME_MONITORING",
  ])
}

# GuardDuty delegated-admin detector, S3 raw export, and sandbox membership
# (docs/plan.md D5, 4.2, #25). Organization auto-enable stays NONE so DEV/PROD
# and future accounts are never auto-enrolled.
resource "aws_guardduty_detector" "main" {
  count = var.guardduty != null ? 1 : 0

  enable                       = true
  finding_publishing_frequency = var.guardduty.finding_publishing_frequency
}

# Pin paid add-on protection plans off so only foundational CloudTrail
# management-event analysis runs (docs/plan.md 9.3 cost assumptions).
resource "aws_guardduty_detector_feature" "disabled_plans" {
  for_each = var.guardduty != null ? local.guardduty_disabled_features : toset([])

  detector_id = aws_guardduty_detector.main[0].id
  name        = each.value
  status      = "DISABLED"
}

resource "aws_guardduty_organization_configuration" "main" {
  count = var.guardduty != null ? 1 : 0

  detector_id                      = aws_guardduty_detector.main[0].id
  auto_enable_organization_members = "NONE"

  depends_on = [aws_guardduty_detector_feature.disabled_plans]
}

resource "aws_guardduty_organization_configuration_feature" "disabled_plans" {
  for_each = var.guardduty != null ? local.guardduty_disabled_features : toset([])

  detector_id = aws_guardduty_detector.main[0].id
  name        = each.value
  auto_enable = "NONE"

  depends_on = [aws_guardduty_organization_configuration.main]
}

resource "aws_guardduty_member" "sandbox" {
  count = var.guardduty != null ? 1 : 0

  account_id  = var.guardduty.sandbox_account_id
  detector_id = aws_guardduty_detector.main[0].id
  email       = var.guardduty.sandbox_account_email
  invite      = false

  # Organization CreateMembers sets relationship_status = Enabled (read back by
  # the AWS provider as invite = true) and GetMembers returns Email = null.
  # Ignore both so subsequent plans never replace or disassociate sandbox.
  lifecycle {
    ignore_changes = [email, invite]
  }

  depends_on = [
    aws_guardduty_organization_configuration.main,
    aws_guardduty_organization_configuration_feature.disabled_plans,
  ]
}

resource "aws_guardduty_member_detector_feature" "sandbox_disabled_plans" {
  for_each = var.guardduty != null ? local.guardduty_disabled_features : toset([])

  detector_id = aws_guardduty_detector.main[0].id
  account_id  = var.guardduty.sandbox_account_id
  name        = each.value
  status      = "DISABLED"

  depends_on = [aws_guardduty_member.sandbox]
}

# Create the `guardduty/` folder marker once out-of-band before applying with
# guardduty enabled (docs/bootstrap.md); keeping aws_s3_object out of state
# preserves the CI plan role's deny-object-reads boundary.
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
  ]
}
