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
