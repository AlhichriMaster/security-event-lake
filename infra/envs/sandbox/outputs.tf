output "stratus_runner_role_arn" {
  description = "Role ARN for the local Stratus Red Team CLI profile."
  value       = aws_iam_role.stratus_runner.arn
}

output "ci_plan_role_arn" {
  description = "GitHub OIDC role ARN for read-only Terraform plans."
  value       = aws_iam_role.ci_plan.arn
}
