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
