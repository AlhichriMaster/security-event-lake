output "platform" {
  description = "Shared platform resources: KMS key, buckets, workgroups, run_log."
  value = {
    kms_key_arn      = module.platform.kms_key_arn
    kms_alias        = module.platform.kms_alias
    platform_bucket  = module.platform.platform_bucket
    ops_database     = module.platform.ops_database
    run_log_table    = module.platform.run_log_table
    writer_workgroup = module.platform.writer_workgroup
    reader_workgroup = module.platform.reader_workgroup
  }
}

output "raw_bucket" {
  description = "Raw source-of-truth bucket name."
  value       = module.sec_lake.raw_bucket
}

output "raw_bucket_arn" {
  description = "Raw source-of-truth bucket ARN."
  value       = module.sec_lake.raw_bucket_arn
}

output "organization_trail_arn" {
  description = "Management-owned organization trail ARN."
  value       = module.sec_lake.organization_trail_arn
}
