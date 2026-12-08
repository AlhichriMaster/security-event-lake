# Run with management-account credentials. The existing organization must have
# all features, SCPs, and CloudTrail trusted access enabled (docs/bootstrap.md).
resource "aws_organizations_delegated_administrator" "cloudtrail" {
  account_id        = var.security_account_id
  service_principal = "cloudtrail.amazonaws.com"
}

# The provider is restricted to us-east-1. GuardDuty organization auto-enable
# belongs in the security account later; do not configure it from management.
resource "aws_guardduty_organization_admin_account" "security" {
  count = var.enable_guardduty_delegation ? 1 : 0

  admin_account_id = var.security_account_id
}
