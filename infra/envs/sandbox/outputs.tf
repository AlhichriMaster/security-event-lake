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
