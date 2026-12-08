output "stratus_runner_role_arn" {
  description = "Role ARN for the local Stratus Red Team CLI profile."
  value       = aws_iam_role.stratus_runner.arn
}
