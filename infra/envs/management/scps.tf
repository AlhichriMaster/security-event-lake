locals {
  # Stable keys, with values validated as account IDs: never attach to Root/OUs.
  member_account_ids = {
    security = var.security_account_id
    sandbox  = var.sandbox_account_id
  }
}

# NotAction exempts global identity, organization, DNS/CDN, billing/cost,
# marketplace, support, Shield and WAF Classic APIs from the region deny.
# Global WAFv2 and CloudFront ACM/KMS operations use us-east-1, already allowed;
# do not exempt their regional APIs (or waf-regional) across all regions.
# Reference: https://docs.aws.amazon.com/controltower/latest/controlreference/primary-region-deny-policy.html
resource "aws_organizations_policy" "region_deny" {
  name        = "sec-deny-outside-us-east-1"
  description = "Deny regional operations outside us-east-1, with global-service exemptions."
  type        = "SERVICE_CONTROL_POLICY"
  content     = file("${path.module}/policies/region-deny.json")
}

resource "aws_organizations_policy" "organization_trail" {
  name        = "sec-protect-organization-trail"
  description = "Protect only the named organization trail; allow separate Stratus trails."
  type        = "SERVICE_CONTROL_POLICY"
  content = templatefile("${path.module}/policies/organization-trail.json.tftpl", {
    organization_trail_name = var.organization_trail_name
  })
}

resource "aws_organizations_policy" "guardduty_membership" {
  name        = "sec-protect-guardduty-membership"
  description = "Prevent the sandbox account from disabling GuardDuty or removing membership."
  type        = "SERVICE_CONTROL_POLICY"
  content     = file("${path.module}/policies/guardduty-membership.json")
}

resource "aws_organizations_policy_attachment" "region_deny" {
  for_each = local.member_account_ids

  policy_id = aws_organizations_policy.region_deny.id
  target_id = each.value
}

# Security is the delegated administrator and must manage the organization trail
# and GuardDuty detectors/members. These protections therefore target sandbox only.
resource "aws_organizations_policy_attachment" "organization_trail" {
  policy_id = aws_organizations_policy.organization_trail.id
  target_id = var.sandbox_account_id
}

resource "aws_organizations_policy_attachment" "guardduty_membership" {
  policy_id = aws_organizations_policy.guardduty_membership.id
  target_id = var.sandbox_account_id
}
