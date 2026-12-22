# security-replay: sec_lake module (env = replay): isolated copy fed by captures; also the disposable bootstrap test.
# Built in week 1 onwards; see docs/plan.md section 4.1.
module "platform" {
  source = "../../modules/platform"

  env           = "replay"
  force_destroy = true
}

module "sec_lake" {
  source = "../../modules/sec_lake"

  env                               = "replay"
  kms_key_arn                       = module.platform.kms_key_arn
  force_destroy                     = true
  state_deletion_protection_enabled = false
  data_origin                       = "capture"
  enable_merge                      = true
  cycle_schedule_enabled            = false
  enable_geoip_refresh              = false
  geoip_refresh_schedule_enabled    = false
  enable_dbt_job                    = true
  dbt_schedule_enabled              = false
  dbt_workgroup                     = module.platform.dbt_workgroup
  ops_alert_emails                  = var.ops_alert_emails
  alert_emails                      = var.alert_emails
  writer_workgroup                  = module.platform.writer_workgroup
  platform_bucket                   = module.platform.platform_bucket
  run_log_table                     = module.platform.run_log_table
}
