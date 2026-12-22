# security-live: the lake's live deployment in the security account
# (docs/plan.md 4.1).
module "platform" {
  source = "../../modules/platform"

  env = "live"

  # Variables only: the key must not depend on the trail or detector that uses it.
  additional_kms_policy_documents = [
    templatefile("${path.module}/policies/cloudtrail-kms.json.tftpl", {
      region                  = var.region
      management_account_id   = var.management_account_id
      organization_trail_name = var.organization_trail_name
    }),
    templatefile("${path.module}/policies/guardduty-kms.json.tftpl", {
      region              = var.region
      security_account_id = var.security_account_id
    }),
  ]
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
  guardduty = var.enable_guardduty ? {
    sandbox_account_id    = var.sandbox_account_id
    sandbox_account_email = var.sandbox_account_email
  } : null
  enable_iam_snapshot            = var.enable_iam_snapshot
  iam_snapshot_schedule_enabled  = var.enable_iam_snapshot
  enable_geoip_refresh           = var.enable_geoip_refresh
  geoip_refresh_schedule_enabled = var.enable_geoip_refresh
  enable_dbt_job                 = true
  dbt_schedule_enabled           = true
  dbt_workgroup                  = module.platform.dbt_workgroup
  iam_snapshot_target_accounts = var.enable_iam_snapshot ? [
    {
      account_id = var.security_account_id
      role_arn   = null
    },
    {
      account_id = var.management_account_id
      role_arn   = "arn:aws:iam::${var.management_account_id}:role/${var.iam_snapshot_read_role_name}"
    },
    {
      account_id = var.sandbox_account_id
      role_arn   = "arn:aws:iam::${var.sandbox_account_id}:role/${var.iam_snapshot_read_role_name}"
    },
  ] : []
  organization_trail = {
    name                  = var.organization_trail_name
    management_account_id = var.management_account_id
    organization_id       = var.organization_id
  }
}
