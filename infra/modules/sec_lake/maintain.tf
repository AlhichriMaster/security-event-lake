locals {
  maintain_name = "${var.name_prefix}-${var.env}-maintain"
}

resource "aws_cloudwatch_log_group" "maintain" {
  count             = var.enable_merge ? 1 : 0
  name              = "/aws/lambda/${local.maintain_name}"
  retention_in_days = var.normaliser_log_retention_days
}

resource "aws_iam_role" "maintain" {
  count = var.enable_merge ? 1 : 0
  name  = local.maintain_name
  assume_role_policy = templatefile("${path.module}/policies/normaliser-trust.json.tftpl", {
    account_id = data.aws_caller_identity.current.account_id
  })
}

resource "aws_iam_role_policy" "maintain" {
  count = var.enable_merge ? 1 : 0
  name  = local.maintain_name
  role  = aws_iam_role.maintain[0].id
  policy = templatefile("${path.module}/policies/maintain.json.tftpl", {
    state_table_arn  = aws_dynamodb_table.state[0].arn
    workgroup_arn    = "arn:aws:athena:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:workgroup/${var.writer_workgroup}"
    glue_arn         = local.glue_arn
    staged_database  = local.staged_database
    curated_database = local.curated_database
    ops_database     = local.ops_database
    platform_bucket  = var.platform_bucket
    kms_key_arn      = var.kms_key_arn
    ops_topic_arn    = aws_sns_topic.ops.arn
    log_group_arn    = aws_cloudwatch_log_group.maintain[0].arn
  })
}

data "archive_file" "maintain" {
  count       = var.enable_merge ? 1 : 0
  type        = "zip"
  output_path = "${path.root}/.build/maintain.zip"
  dynamic "source" {
    for_each = toset(["pipeline/__init__.py", "pipeline/maintain.py", "pipeline/maintain_sql.py", "pipeline/alerts.py", "pipeline/detect.py", "pipeline/cycle.py", "pipeline/merge.py", "pipeline/merge_sql.py", "ingestion/normaliser/schemas.json"])
    content {
      content  = file("${path.module}/../../../${source.value}")
      filename = source.value
    }
  }
}

resource "aws_lambda_function" "maintain" {
  count            = var.enable_merge ? 1 : 0
  function_name    = local.maintain_name
  role             = aws_iam_role.maintain[0].arn
  handler          = "pipeline.maintain.lambda_handler"
  runtime          = "python3.13"
  architectures    = ["arm64"]
  memory_size      = 256
  timeout          = 300
  filename         = data.archive_file.maintain[0].output_path
  source_code_hash = data.archive_file.maintain[0].output_base64sha256
  environment {
    variables = {
      STATE_TABLE                       = aws_dynamodb_table.state[0].name
      WORKGROUP                         = var.writer_workgroup
      STAGED_DB                         = local.staged_database
      CURATED_DB                        = local.curated_database
      RUN_LOG_TABLE                     = var.run_log_table
      OPS_TOPIC_ARN                     = aws_sns_topic.ops.arn
      VACUUM_MAX_SNAPSHOT_AGE_SECONDS   = "259200"
      VACUUM_MIN_SNAPSHOTS_TO_KEEP      = "5"
      VACUUM_MAX_METADATA_FILES_TO_KEEP = "50"
      OPTIMIZE_DATA_FILE_THRESHOLD      = "5"
      OPTIMIZE_DELETE_FILE_THRESHOLD    = "2"
    }
  }
  reserved_concurrent_executions = 1
  depends_on                     = [aws_iam_role_policy.maintain, aws_cloudwatch_log_group.maintain]
}

resource "aws_cloudwatch_metric_alarm" "maintain_lambda_errors" {
  count               = var.enable_merge ? 1 : 0
  alarm_name          = "${local.maintain_name}-errors"
  alarm_description   = "Cycle maintenance Lambda failed; Catch routes the cycle past Maintain so check CloudWatch Logs."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.maintain[0].function_name
  }

  alarm_actions = [aws_sns_topic.ops.arn]
  depends_on    = [aws_sns_topic_policy.ops]
}

resource "aws_cloudwatch_metric_alarm" "maintain_lambda_throttles" {
  count               = var.enable_merge ? 1 : 0
  alarm_name          = "${local.maintain_name}-throttles"
  alarm_description   = "Cycle maintenance Lambda was throttled."
  namespace           = "AWS/Lambda"
  metric_name         = "Throttles"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.maintain[0].function_name
  }

  alarm_actions = [aws_sns_topic.ops.arn]
  depends_on    = [aws_sns_topic_policy.ops]
}
