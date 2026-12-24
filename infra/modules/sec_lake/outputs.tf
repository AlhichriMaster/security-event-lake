output "landing_bucket" {
  description = "Normaliser landing bucket name."
  value       = aws_s3_bucket.landing.id
}

output "normaliser_function_name" {
  description = "Normaliser Lambda function name."
  value       = aws_lambda_function.normaliser.function_name
}

output "raw_bucket" {
  description = "Raw source-of-truth bucket name."
  value       = aws_s3_bucket.raw.id
}

output "raw_bucket_arn" {
  description = "Raw source-of-truth bucket ARN."
  value       = aws_s3_bucket.raw.arn
}

output "organization_trail_arn" {
  description = "Management-owned organization trail ARN, or null when no trail is configured."
  value       = one(aws_cloudtrail.organization[*].arn)
}

output "raw_queue_arn" {
  description = "Raw object notification queue ARN."
  value       = aws_sqs_queue.raw_objects.arn
}

output "raw_queue_url" {
  description = "Raw object notification queue URL."
  value       = aws_sqs_queue.raw_objects.id
}

output "raw_dlq_arn" {
  description = "Raw object processing and EventBridge delivery DLQ ARN."
  value       = aws_sqs_queue.raw_objects_dlq.arn
}

output "raw_dlq_url" {
  description = "Raw object processing and EventBridge delivery DLQ URL."
  value       = aws_sqs_queue.raw_objects_dlq.id
}

output "ops_topic_arn" {
  description = "Operational alarm SNS topic ARN."
  value       = aws_sns_topic.ops.arn
}

output "raw_cloudtrail_rule_name" {
  description = "Default-bus rule forwarding raw CloudTrail objects."
  value       = aws_cloudwatch_event_rule.raw_cloudtrail.name
}

output "raw_guardduty_rule_name" {
  description = "Default-bus rule forwarding raw GuardDuty export objects."
  value       = aws_cloudwatch_event_rule.raw_guardduty.name
}

output "guardduty_detector_id" {
  description = "Delegated GuardDuty detector ID, or null when GuardDuty is disabled."
  value       = one(aws_guardduty_detector.main[*].id)
}

output "guardduty_detector_arn" {
  description = "Delegated GuardDuty detector ARN, or null when GuardDuty is disabled."
  value       = one(aws_guardduty_detector.main[*].arn)
}

output "guardduty_publishing_destination_id" {
  description = "GuardDuty S3 export destination ID, or null when GuardDuty is disabled."
  value       = one(aws_guardduty_publishing_destination.raw[*].destination_id)
}

output "landing_database_name" {
  description = "Glue database containing projected normaliser landing tables."
  value       = aws_glue_catalog_database.landing.name
}

output "merge_function_name" {
  description = "Staging merge Lambda function name."
  value       = one(aws_lambda_function.merge[*].function_name)
}

output "maintain_function_name" {
  description = "Cycle maintenance Lambda function name."
  value       = one(aws_lambda_function.maintain[*].function_name)
}

output "state_table_name" {
  description = "DynamoDB cycle state table name."
  value       = one(aws_dynamodb_table.state[*].name)
}

output "staged_database_name" {
  description = "Glue database containing staged Iceberg tables."
  value       = one(aws_glue_catalog_database.staged[*].name)
}
output "cycle_start_function_name" {
  description = "Cycle starter Lambda function name for manual invocations."
  value       = one(aws_lambda_function.cycle_start[*].function_name)
}

output "cycle_state_machine_arn" {
  description = "Cycle Step Functions state machine ARN."
  value       = one(aws_sfn_state_machine.cycle[*].arn)
}

output "alerts_topic_arn" {
  description = "Alerts SNS topic ARN."
  value       = one(aws_sns_topic.alerts[*].arn)
}

output "merge_read_settle_seconds" {
  description = "Seconds landing rows must age before staging merge reads them."
  value       = var.normaliser_timeout_seconds + 60
}

output "iam_inventory_table_name" {
  description = "Glue table name for raw IAM inventory snapshots."
  value       = aws_glue_catalog_table.iam_inventory.name
}

output "iam_snapshot_function_name" {
  description = "IAM snapshot Lambda function name, or null when disabled."
  value       = one(aws_lambda_function.iam_snapshot[*].function_name)
}

output "iam_snapshot_role_arn" {
  description = "IAM snapshot Lambda execution role ARN, or null when disabled."
  value       = one(aws_iam_role.iam_snapshot[*].arn)
}

output "geoip_table_names" {
  description = "Sorted Glue landing table names for raw GeoLite2 CSV datasets."
  value       = sort([for table in aws_glue_catalog_table.geoip : table.name])
}

output "geoip_refresh_function_name" {
  description = "GeoLite2 refresh Lambda function name, or null when disabled."
  value       = one(aws_lambda_function.geoip_refresh[*].function_name)
}

output "geoip_secret_arn" {
  description = "Secrets Manager secret ARN holding MaxMind GeoLite2 credentials, or null when disabled."
  value       = one(aws_secretsmanager_secret.maxmind_geolite2[*].arn)
}

output "dbt_ecr_repository_url" {
  description = "ECR repository URL for the daily dbt Lambda container image, or null when disabled."
  value       = one(aws_ecr_repository.dbt[*].repository_url)
}

output "dbt_function_name" {
  description = "Daily dbt container Lambda function name, or null when disabled."
  value       = one(aws_lambda_function.dbt[*].function_name)
}

output "dbt_start_function_name" {
  description = "Daily dbt Step Functions starter Lambda function name, or null when disabled."
  value       = one(aws_lambda_function.dbt_start[*].function_name)
}

output "dbt_state_machine_arn" {
  description = "Daily dbt Step Functions state machine ARN, or null when disabled."
  value       = one(aws_sfn_state_machine.daily_dbt[*].arn)
}
