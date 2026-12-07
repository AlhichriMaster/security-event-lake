output "state_bucket" {
  description = "Name of the Terraform state bucket."
  value       = aws_s3_bucket.state.bucket
}

output "backend_hcl" {
  description = "Paste into infra/envs/<env>/backend.hcl (adjust profile per environment)."
  value       = <<-EOT
    bucket       = "${aws_s3_bucket.state.bucket}"
    region       = "${var.region}"
    profile      = "${var.aws_profile}"
    use_lockfile = true
    encrypt      = true
  EOT
}
