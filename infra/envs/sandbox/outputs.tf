output "stratus_runner_role_arn" {
  description = "Role ARN for the local Stratus Red Team CLI profile."
  value       = aws_iam_role.stratus_runner.arn
}

output "ci_plan_role_arn" {
  description = "GitHub OIDC role ARN for read-only Terraform plans."
  value       = aws_iam_role.ci_plan.arn
}

output "iam_snapshot_read_role_arn" {
  description = "Cross-account IAM read role ARN assumed by security's iam-snapshot Lambda, or null when disabled."
  value       = one(aws_iam_role.iam_snapshot_read[*].arn)
}

output "normal_activity_function_name" {
  description = "Normal-activity Lambda name, or null when disabled."
  value       = one(aws_lambda_function.normal_activity[*].function_name)
}

output "normal_activity_role_arn" {
  description = "Normal-activity execution role ARN, or null when disabled."
  value       = one(aws_iam_role.normal_activity[*].arn)
}

output "normal_activity_schedule_rule_name" {
  description = "Normal-activity EventBridge rule name, or null when disabled."
  value       = one(aws_cloudwatch_event_rule.normal_activity_schedule[*].name)
}
