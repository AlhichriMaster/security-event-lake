output "landing_bucket" {
  description = "Normaliser landing bucket name."
  value       = module.sec_lake.landing_bucket
}

output "normaliser_function_name" {
  description = "Normaliser Lambda function name."
  value       = module.sec_lake.normaliser_function_name
}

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
    ci_workgroup     = module.platform.ci_workgroup
    dbt_workgroup    = module.platform.dbt_workgroup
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

output "raw_queue_arn" {
  description = "Raw object notification queue ARN."
  value       = module.sec_lake.raw_queue_arn
}

output "raw_queue_url" {
  description = "Raw object notification queue URL."
  value       = module.sec_lake.raw_queue_url
}

output "raw_dlq_arn" {
  description = "Raw object processing and EventBridge delivery DLQ ARN."
  value       = module.sec_lake.raw_dlq_arn
}

output "raw_dlq_url" {
  description = "Raw object processing and EventBridge delivery DLQ URL."
  value       = module.sec_lake.raw_dlq_url
}

output "ops_topic_arn" {
  description = "Operational alarm SNS topic ARN."
  value       = module.sec_lake.ops_topic_arn
}

output "alerts_topic_arn" {
  description = "Alerts SNS topic ARN."
  value       = module.sec_lake.alerts_topic_arn
}

output "raw_cloudtrail_rule_name" {
  description = "Default-bus rule forwarding raw CloudTrail objects."
  value       = module.sec_lake.raw_cloudtrail_rule_name
}

output "landing_database_name" {
  description = "Glue database containing projected normaliser landing tables."
  value       = module.sec_lake.landing_database_name
}

output "merge_function_name" {
  description = "Staging merge Lambda function name."
  value       = module.sec_lake.merge_function_name
}

output "maintain_function_name" {
  description = "Cycle maintenance Lambda function name."
  value       = module.sec_lake.maintain_function_name
}

output "state_table_name" {
  description = "DynamoDB cycle state table name."
  value       = module.sec_lake.state_table_name
}

output "staged_database_name" {
  description = "Glue database containing staged Iceberg tables."
  value       = module.sec_lake.staged_database_name
}

output "cycle_start_function_name" {
  description = "Cycle starter Lambda function name for manual invocations."
  value       = module.sec_lake.cycle_start_function_name
}

output "cycle_state_machine_arn" {
  description = "Cycle Step Functions state machine ARN."
  value       = module.sec_lake.cycle_state_machine_arn
}

output "merge_read_settle_seconds" {
  description = "Seconds landing rows must age before staging merge reads them."
  value       = module.sec_lake.merge_read_settle_seconds
}

output "iam_inventory_table_name" {
  description = "Glue table name for raw IAM inventory snapshots."
  value       = module.sec_lake.iam_inventory_table_name
}

output "iam_snapshot_function_name" {
  description = "IAM snapshot Lambda function name (null in replay where disabled)."
  value       = module.sec_lake.iam_snapshot_function_name
}

output "iam_snapshot_role_arn" {
  description = "IAM snapshot Lambda execution role ARN (null in replay where disabled)."
  value       = module.sec_lake.iam_snapshot_role_arn
}

output "geoip_table_names" {
  description = "Sorted Glue landing table names for raw GeoLite2 CSV datasets."
  value       = module.sec_lake.geoip_table_names
}

output "geoip_refresh_function_name" {
  description = "GeoLite2 refresh Lambda function name (null in replay where disabled)."
  value       = module.sec_lake.geoip_refresh_function_name
}

output "geoip_secret_arn" {
  description = "Secrets Manager secret ARN holding MaxMind GeoLite2 credentials (null in replay where disabled)."
  value       = module.sec_lake.geoip_secret_arn
}

output "dbt_ecr_repository_url" {
  description = "ECR repository URL for the replay dbt Lambda container image."
  value       = module.sec_lake.dbt_ecr_repository_url
}

output "dbt_function_name" {
  description = "Replay dbt container Lambda function name."
  value       = module.sec_lake.dbt_function_name
}

output "dbt_start_function_name" {
  description = "Replay dbt Step Functions starter Lambda function name."
  value       = module.sec_lake.dbt_start_function_name
}

output "dbt_state_machine_arn" {
  description = "Replay dbt Step Functions state machine ARN."
  value       = module.sec_lake.dbt_state_machine_arn
}

output "ci_replay_role_arn" {
  description = "GitHub OIDC role for the weekly replay and capture assertions."
  value       = aws_iam_role.ci_replay.arn
}

output "orphan_probe_function_name" {
  description = "Replay-only Lambda for testing the writer query fence."
  value       = aws_lambda_function.orphan_probe.function_name
}
