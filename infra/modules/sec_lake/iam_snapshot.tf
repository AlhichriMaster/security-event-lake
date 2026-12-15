# Daily cross-account IAM inventory snapshots (#26, docs/plan.md 6.1 and 6.5).
locals {
  iam_snapshot_name     = "${var.name_prefix}-${var.env}-iam-snapshot"
  iam_inventory_columns = jsondecode(file("${path.module}/../../../ingestion/iam_snapshot/schema.json"))
  iam_snapshot_target_role_arns = [
    for target in var.iam_snapshot_target_accounts : target.role_arn
    if target.role_arn != null
  ]
}

resource "aws_glue_catalog_table" "iam_inventory" {
  name          = "iam_inventory"
  database_name = aws_glue_catalog_database.landing.name
  table_type    = "EXTERNAL_TABLE"

  parameters = {
    "EXTERNAL"                             = "TRUE"
    "classification"                       = "json"
    "compressionType"                      = "gzip"
    "projection.enabled"                   = "true"
    "projection.ingest_date.type"          = "date"
    "projection.ingest_date.format"        = "yyyy-MM-dd"
    "projection.ingest_date.range"         = "2026-12-01,NOW"
    "projection.ingest_date.interval"      = "1"
    "projection.ingest_date.interval.unit" = "DAYS"
    "storage.location.template"            = "s3://${aws_s3_bucket.raw.id}/iam/inventory/ingest_date=$${ingest_date}/"
  }

  partition_keys {
    name = "ingest_date"
    type = "string"
  }

  storage_descriptor {
    location      = "s3://${aws_s3_bucket.raw.id}/iam/inventory/"
    input_format  = "org.apache.hadoop.mapred.TextInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"
    compressed    = true

    ser_de_info {
      serialization_library = "org.openx.data.jsonserde.JsonSerDe"
      parameters = {
        "timestamp.formats" = "yyyy-MM-dd'T'HH:mm:ss.SSSSSS'Z',yyyy-MM-dd'T'HH:mm:ss'Z'"
      }
    }

    dynamic "columns" {
      for_each = local.iam_inventory_columns
      content {
        name = columns.value.name
        type = columns.value.type
      }
    }
  }
}

resource "aws_cloudwatch_log_group" "iam_snapshot" {
  count = var.enable_iam_snapshot ? 1 : 0

  name              = "/aws/lambda/${local.iam_snapshot_name}"
  retention_in_days = var.normaliser_log_retention_days
}

resource "aws_iam_role" "iam_snapshot" {
  count = var.enable_iam_snapshot ? 1 : 0

  name = local.iam_snapshot_name
  assume_role_policy = templatefile("${path.module}/policies/normaliser-trust.json.tftpl", {
    account_id = data.aws_caller_identity.current.account_id
  })
}

resource "aws_iam_role_policy" "iam_snapshot" {
  count = var.enable_iam_snapshot ? 1 : 0

  name = local.iam_snapshot_name
  role = aws_iam_role.iam_snapshot[0].id
  policy = templatefile("${path.module}/policies/iam-snapshot.json.tftpl", {
    raw_bucket_arn   = aws_s3_bucket.raw.arn
    kms_key_arn      = var.kms_key_arn
    ops_topic_arn    = aws_sns_topic.ops.arn
    log_group_arn    = aws_cloudwatch_log_group.iam_snapshot[0].arn
    target_role_arns = local.iam_snapshot_target_role_arns
  })
}

data "archive_file" "iam_snapshot" {
  count = var.enable_iam_snapshot ? 1 : 0

  type        = "zip"
  source_dir  = "${path.module}/../../../ingestion/iam_snapshot"
  output_path = "${path.root}/.build/iam_snapshot.zip"
  excludes    = ["__pycache__", "__pycache__/**", ".gitkeep"]
}

resource "aws_lambda_function" "iam_snapshot" {
  count = var.enable_iam_snapshot ? 1 : 0

  function_name    = local.iam_snapshot_name
  role             = aws_iam_role.iam_snapshot[0].arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.13"
  architectures    = ["arm64"]
  memory_size      = 256
  timeout          = 120
  filename         = data.archive_file.iam_snapshot[0].output_path
  source_code_hash = data.archive_file.iam_snapshot[0].output_base64sha256

  environment {
    variables = {
      RAW_BUCKET           = aws_s3_bucket.raw.id
      KMS_KEY_ARN          = var.kms_key_arn
      DATA_ORIGIN          = var.data_origin
      OPS_TOPIC_ARN        = aws_sns_topic.ops.arn
      TARGET_ACCOUNTS_JSON = jsonencode(var.iam_snapshot_target_accounts)
    }
  }

  depends_on = [aws_cloudwatch_log_group.iam_snapshot, aws_iam_role_policy.iam_snapshot]
}

resource "aws_cloudwatch_metric_alarm" "iam_snapshot_errors" {
  count = var.enable_iam_snapshot ? 1 : 0

  alarm_name          = "${local.iam_snapshot_name}-errors"
  alarm_description   = "Daily IAM inventory snapshot Lambda failed."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.iam_snapshot[0].function_name
  }

  alarm_actions = [aws_sns_topic.ops.arn]
  ok_actions    = [aws_sns_topic.ops.arn]

  depends_on = [aws_sns_topic_policy.ops]
}

resource "aws_cloudwatch_event_rule" "iam_snapshot_schedule" {
  count = var.enable_iam_snapshot && var.iam_snapshot_schedule_enabled ? 1 : 0

  name                = "${local.iam_snapshot_name}-schedule"
  description         = "Runs the daily cross-account IAM inventory snapshot."
  schedule_expression = var.iam_snapshot_schedule_expression
}

resource "aws_cloudwatch_event_target" "iam_snapshot_schedule" {
  count = var.enable_iam_snapshot && var.iam_snapshot_schedule_enabled ? 1 : 0

  rule      = aws_cloudwatch_event_rule.iam_snapshot_schedule[0].name
  target_id = "iam-snapshot"
  arn       = aws_lambda_function.iam_snapshot[0].arn

  retry_policy {
    maximum_event_age_in_seconds = 3600
    maximum_retry_attempts       = 2
  }

  depends_on = [aws_lambda_permission.iam_snapshot_schedule]
}

resource "aws_lambda_permission" "iam_snapshot_schedule" {
  count = var.enable_iam_snapshot && var.iam_snapshot_schedule_enabled ? 1 : 0

  statement_id  = "AllowIamSnapshotSchedule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.iam_snapshot[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.iam_snapshot_schedule[0].arn
}
