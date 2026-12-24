resource "aws_cloudwatch_log_group" "normal_activity" {
  count             = var.normal_activity_enabled ? 1 : 0
  name              = "/aws/lambda/${var.normal_activity_function_name}"
  retention_in_days = var.normal_activity_log_retention_days
}

resource "aws_iam_role" "normal_activity" {
  count = var.normal_activity_enabled ? 1 : 0
  name  = var.normal_activity_function_name
  assume_role_policy = templatefile("${path.module}/policies/normal-activity-trust.json.tftpl", {
    sandbox_account_id = var.sandbox_account_id
  })
}

resource "aws_iam_role_policy" "normal_activity" {
  count = var.normal_activity_enabled ? 1 : 0
  name  = var.normal_activity_function_name
  role  = aws_iam_role.normal_activity[0].id
  policy = templatefile("${path.module}/policies/normal-activity.json.tftpl", {
    log_group_arn = aws_cloudwatch_log_group.normal_activity[0].arn
  })
}

data "archive_file" "normal_activity" {
  count       = var.normal_activity_enabled ? 1 : 0
  type        = "zip"
  output_path = "${path.root}/.build/normal_activity.zip"

  # zipimport needs a package marker when the zip has no directory entries.
  source {
    filename = "ingestion/__init__.py"
    content  = try(file("${path.module}/../../../ingestion/__init__.py"), "")
  }

  dynamic "source" {
    for_each = toset(["ingestion/sandbox_activity/__init__.py", "ingestion/sandbox_activity/handler.py"])
    content {
      content  = file("${path.module}/../../../${source.value}")
      filename = source.value
    }
  }
}

resource "aws_lambda_function" "normal_activity" {
  count                          = var.normal_activity_enabled ? 1 : 0
  function_name                  = var.normal_activity_function_name
  role                           = aws_iam_role.normal_activity[0].arn
  handler                        = "ingestion.sandbox_activity.handler.lambda_handler"
  runtime                        = "python3.13"
  architectures                  = ["arm64"]
  memory_size                    = 128
  timeout                        = 30
  reserved_concurrent_executions = var.normal_activity_reserved_concurrency
  filename                       = data.archive_file.normal_activity[0].output_path
  source_code_hash               = data.archive_file.normal_activity[0].output_base64sha256
  depends_on                     = [aws_iam_role_policy.normal_activity, aws_cloudwatch_log_group.normal_activity]
}

# Replaying failed batches can trip the discovery_burst denied-call threshold.
resource "aws_lambda_function_event_invoke_config" "normal_activity" {
  count                        = var.normal_activity_enabled ? 1 : 0
  function_name                = aws_lambda_function.normal_activity[0].function_name
  maximum_retry_attempts       = 0
  maximum_event_age_in_seconds = 60
}

resource "aws_cloudwatch_event_rule" "normal_activity_schedule" {
  count               = var.normal_activity_enabled && var.normal_activity_schedule_enabled ? 1 : 0
  name                = "${var.normal_activity_function_name}-schedule"
  schedule_expression = var.normal_activity_schedule_expression
  state               = "ENABLED"
}

resource "aws_lambda_permission" "normal_activity_schedule" {
  count         = var.normal_activity_enabled && var.normal_activity_schedule_enabled ? 1 : 0
  statement_id  = "AllowNormalActivitySchedule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.normal_activity[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.normal_activity_schedule[0].arn
}

resource "aws_cloudwatch_event_target" "normal_activity_schedule" {
  count     = var.normal_activity_enabled && var.normal_activity_schedule_enabled ? 1 : 0
  rule      = aws_cloudwatch_event_rule.normal_activity_schedule[0].name
  target_id = "normal-activity"
  arn       = aws_lambda_function.normal_activity[0].arn

  retry_policy {
    maximum_event_age_in_seconds = 300
    maximum_retry_attempts       = 1
  }

  depends_on = [aws_lambda_permission.normal_activity_schedule]
}
