locals {
  # Writer: the only workgroup that may change Iceberg tables; the cycle's Guard
  # step fences orphaned queries in it (docs/plan.md 6.4). Reader: dashboards
  # and ad-hoc queries. CI: the rule truth harness (tools/rules_athena.py) on
  # throwaway ci_* databases; never fenced by Guard, never touches the lake.
  workgroups = {
    writer = var.writer_scan_limit_bytes
    reader = var.reader_scan_limit_bytes
    ci     = var.ci_scan_limit_bytes
    dbt    = var.dbt_scan_limit_bytes
  }
}

resource "aws_athena_workgroup" "this" {
  for_each = local.workgroups

  name          = "${var.name_prefix}-${var.env}-${each.key}"
  description   = "${var.name_prefix} ${var.env} ${each.key} workgroup"
  force_destroy = var.force_destroy

  configuration {
    enforce_workgroup_configuration    = true
    publish_cloudwatch_metrics_enabled = true
    bytes_scanned_cutoff_per_query     = each.value

    engine_version {
      selected_engine_version = "Athena engine version 3"
    }

    result_configuration {
      output_location       = "s3://${aws_s3_bucket.platform.bucket}/athena-results/${each.key}/"
      expected_bucket_owner = data.aws_caller_identity.current.account_id

      encryption_configuration {
        encryption_option = "SSE_KMS"
        kms_key_arn       = aws_kms_key.lake.arn
      }
    }
  }
}
