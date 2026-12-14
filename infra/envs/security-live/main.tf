# security-live: the lake's live deployment in the security account
# (docs/plan.md 4.1).
module "platform" {
  source = "../../modules/platform"

  env = "live"

  # Variables only: the key must not depend on the trail that uses it.
  additional_kms_policy_documents = [templatefile("${path.module}/policies/cloudtrail-kms.json.tftpl", {
    region                  = var.region
    management_account_id   = var.management_account_id
    organization_trail_name = var.organization_trail_name
  })]
}

module "sec_lake" {
  source = "../../modules/sec_lake"

  env                    = "live"
  kms_key_arn            = module.platform.kms_key_arn
  ops_alert_emails       = var.ops_alert_emails
  alert_emails           = var.alert_emails
  enable_merge           = true
  cycle_schedule_enabled = true
  writer_workgroup       = module.platform.writer_workgroup
  platform_bucket        = module.platform.platform_bucket
  run_log_table          = module.platform.run_log_table
  organization_trail = {
    name                  = var.organization_trail_name
    management_account_id = var.management_account_id
    organization_id       = var.organization_id
  }
}
