output "kms_key_arn" {
  description = "ARN of the lake KMS key."
  value       = aws_kms_key.lake.arn
}

output "kms_alias" {
  description = "Alias of the lake KMS key."
  value       = aws_kms_alias.lake.name
}

output "platform_bucket" {
  description = "Bucket holding Athena results and platform Iceberg tables."
  value       = aws_s3_bucket.platform.bucket
}

output "ops_database" {
  description = "Glue database for operational tables."
  value       = aws_glue_catalog_database.ops.name
}

output "run_log_table" {
  description = "Fully qualified run_log table name."
  value       = "${aws_glue_catalog_database.ops.name}.${aws_glue_catalog_table.run_log.name}"
}

output "writer_workgroup" {
  description = "Athena workgroup allowed to write Iceberg tables."
  value       = aws_athena_workgroup.this["writer"].name
}

output "reader_workgroup" {
  description = "Athena workgroup for dashboards and ad-hoc queries."
  value       = aws_athena_workgroup.this["reader"].name
}

output "ci_workgroup" {
  description = "Athena workgroup for the CI rule truth harness."
  value       = aws_athena_workgroup.this["ci"].name
}

output "dbt_workgroup" {
  description = "Dedicated Athena workgroup for daily and local dbt runs."
  value       = aws_athena_workgroup.this["dbt"].name
}
