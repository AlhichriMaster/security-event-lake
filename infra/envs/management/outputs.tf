output "iam_snapshot_read_role_arn" {
  description = "Cross-account IAM read role ARN assumed by security's iam-snapshot Lambda."
  value       = aws_iam_role.iam_snapshot_read.arn
}
