locals {
  cycle_metric_namespace = "SecurityEventLake/${var.name_prefix}-${var.env}"
  cycle_name             = "${var.name_prefix}-${var.env}-cycle"
  # Construct the ARN to avoid a Lambda environment / state-machine dependency cycle.
  cycle_arn = "arn:aws:states:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:stateMachine:${local.cycle_name}"
}

resource "aws_cloudwatch_log_group" "cycle" {
  count             = var.enable_merge ? 1 : 0
  name              = "/aws/lambda/${local.cycle_name}"
  retention_in_days = var.normaliser_log_retention_days
}

resource "aws_cloudwatch_log_group" "cycle_start" {
  count             = var.enable_merge ? 1 : 0
  name              = "/aws/lambda/${local.cycle_name}-start"
  retention_in_days = var.normaliser_log_retention_days
}

resource "aws_iam_role" "cycle" {
  count = var.enable_merge ? 1 : 0
  name  = local.cycle_name
  assume_role_policy = templatefile("${path.module}/policies/normaliser-trust.json.tftpl", {
    account_id = data.aws_caller_identity.current.account_id
  })
}

resource "aws_iam_role" "cycle_start" {
  count = var.enable_merge ? 1 : 0
  name  = "${local.cycle_name}-start"
  assume_role_policy = templatefile("${path.module}/policies/normaliser-trust.json.tftpl", {
    account_id = data.aws_caller_identity.current.account_id
  })
}

# The only INSERT issued by cycle is run_log. No staged/landing catalog or objects.
resource "aws_iam_role_policy" "cycle" {
  count = var.enable_merge ? 1 : 0
  name  = local.cycle_name
  role  = aws_iam_role.cycle[0].id
  policy = templatefile("${path.module}/policies/cycle.json.tftpl", {
    metric_namespace  = local.cycle_metric_namespace
    state_machine_arn = local.cycle_arn
    execution_arn     = "arn:aws:states:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:execution:${local.cycle_name}:*"
    workgroup_arn     = "arn:aws:athena:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:workgroup/${var.writer_workgroup}"
    glue_arn          = local.glue_arn
    ops_database      = local.ops_database
    platform_bucket   = var.platform_bucket
    kms_key_arn       = var.kms_key_arn
    state_table_arn   = aws_dynamodb_table.state[0].arn
    log_group_arn     = aws_cloudwatch_log_group.cycle[0].arn
  })
}

resource "aws_iam_role_policy" "cycle_start" {
  count = var.enable_merge ? 1 : 0
  name  = "${local.cycle_name}-start"
  role  = aws_iam_role.cycle_start[0].id
  policy = templatefile("${path.module}/policies/cycle-start.json.tftpl", {
    state_machine_arn = local.cycle_arn
    log_group_arn     = aws_cloudwatch_log_group.cycle_start[0].arn
  })
}

# Both handlers share a small, explicit archive; no pyarrow or local caches.
data "archive_file" "cycle" {
  count       = var.enable_merge ? 1 : 0
  type        = "zip"
  output_path = "${path.root}/.build/cycle.zip"
  dynamic "source" {
    for_each = toset(["pipeline/__init__.py", "pipeline/cycle.py", "pipeline/merge.py", "pipeline/merge_sql.py", "ingestion/normaliser/schemas.json"])
    content {
      content  = file("${path.module}/../../../${source.value}")
      filename = source.value
    }
  }
}

resource "aws_lambda_function" "cycle" {
  count            = var.enable_merge ? 1 : 0
  function_name    = local.cycle_name
  role             = aws_iam_role.cycle[0].arn
  handler          = "pipeline.cycle.lambda_handler"
  runtime          = "python3.13"
  architectures    = ["arm64"]
  memory_size      = 256
  timeout          = 300
  filename         = data.archive_file.cycle[0].output_path
  source_code_hash = data.archive_file.cycle[0].output_base64sha256
  environment {
    variables = {
      STATE_MACHINE_ARN      = local.cycle_arn
      WORKGROUP              = var.writer_workgroup
      RUN_LOG_TABLE          = var.run_log_table
      STATE_TABLE            = aws_dynamodb_table.state[0].name
      ORPHAN_AGE_SECONDS     = tostring(aws_lambda_function.merge[0].timeout + 60)
      FENCE_LOOKBACK_SECONDS = "7200"
      METRIC_NAMESPACE       = local.cycle_metric_namespace
    }
  }
  depends_on = [aws_iam_role_policy.cycle, aws_cloudwatch_log_group.cycle]
}

resource "aws_lambda_function" "cycle_start" {
  count            = var.enable_merge ? 1 : 0
  function_name    = "${local.cycle_name}-start"
  role             = aws_iam_role.cycle_start[0].arn
  handler          = "pipeline.cycle.start_handler"
  runtime          = "python3.13"
  architectures    = ["arm64"]
  memory_size      = 256
  timeout          = 300
  filename         = data.archive_file.cycle[0].output_path
  source_code_hash = data.archive_file.cycle[0].output_base64sha256
  environment {
    variables = {
      STATE_MACHINE_ARN = local.cycle_arn
    }
  }
  depends_on = [aws_iam_role_policy.cycle_start, aws_cloudwatch_log_group.cycle_start]
}

resource "aws_iam_role" "cycle_machine" {
  count = var.enable_merge ? 1 : 0
  name  = "${local.cycle_name}-machine"
  assume_role_policy = templatefile("${path.module}/policies/cycle-machine-trust.json.tftpl", {
    account_id        = data.aws_caller_identity.current.account_id
    state_machine_arn = local.cycle_arn
  })
}

resource "aws_iam_role_policy" "cycle_machine" {
  count = var.enable_merge ? 1 : 0
  name  = "${local.cycle_name}-machine"
  role  = aws_iam_role.cycle_machine[0].id
  policy = templatefile("${path.module}/policies/cycle-machine.json.tftpl", {
    cycle_function_arn    = aws_lambda_function.cycle[0].arn
    merge_function_arn    = aws_lambda_function.merge[0].arn
    detect_function_arn   = aws_lambda_function.detect[0].arn
    alerts_function_arn   = aws_lambda_function.alerts[0].arn
    project_function_arn  = aws_lambda_function.project[0].arn
    maintain_function_arn = aws_lambda_function.maintain[0].arn
  })
}

resource "aws_sfn_state_machine" "cycle" {
  count    = var.enable_merge ? 1 : 0
  name     = local.cycle_name
  type     = "STANDARD"
  role_arn = aws_iam_role.cycle_machine[0].arn
  definition = templatefile("${path.module}/cycle.asl.json.tftpl", {
    cycle_function_arn    = aws_lambda_function.cycle[0].arn
    merge_function_arn    = aws_lambda_function.merge[0].arn
    detect_function_arn   = aws_lambda_function.detect[0].arn
    alerts_function_arn   = aws_lambda_function.alerts[0].arn
    project_function_arn  = aws_lambda_function.project[0].arn
    maintain_function_arn = aws_lambda_function.maintain[0].arn
  })
  depends_on = [aws_iam_role_policy.cycle_machine]
}

# An EventBridge scheduled rule, not EventBridge Scheduler: Scheduler delivered
# its <aws.scheduler.scheduled-time> context attribute to this Lambda target
# unsubstituted. A scheduled rule's event always carries the trigger time in
# $.time, and retries of one event keep it, so duplicates map to the same slot.
resource "aws_cloudwatch_event_rule" "cycle_schedule" {
  count               = var.enable_merge && var.cycle_schedule_enabled ? 1 : 0
  name                = "${local.cycle_name}-schedule"
  description         = "Starts one cycle per five-minute slot."
  schedule_expression = "rate(5 minutes)"
}

resource "aws_cloudwatch_event_target" "cycle_schedule" {
  count     = var.enable_merge && var.cycle_schedule_enabled ? 1 : 0
  rule      = aws_cloudwatch_event_rule.cycle_schedule[0].name
  target_id = "starter"
  arn       = aws_lambda_function.cycle_start[0].arn
  input_transformer {
    input_paths = {
      time = "$.time"
    }
    input_template = "{\"scheduled_time\":<time>}"
  }
  retry_policy {
    maximum_event_age_in_seconds = 300
    maximum_retry_attempts       = 3
  }
  depends_on = [aws_sfn_state_machine.cycle, aws_lambda_permission.cycle_schedule]
}

resource "aws_lambda_permission" "cycle_schedule" {
  count         = var.enable_merge && var.cycle_schedule_enabled ? 1 : 0
  statement_id  = "AllowCycleSchedule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.cycle_start[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.cycle_schedule[0].arn
}

resource "aws_cloudwatch_event_rule" "cycle_failed" {
  count = var.enable_merge ? 1 : 0
  name  = "${local.cycle_name}-failed"
  event_pattern = jsonencode({
    source        = ["aws.states"]
    "detail-type" = ["Step Functions Execution Status Change"]
    detail = {
      stateMachineArn = [aws_sfn_state_machine.cycle[0].arn]
      status          = ["FAILED", "TIMED_OUT", "ABORTED"]
    }
  })
}

resource "aws_cloudwatch_event_target" "cycle_failed" {
  count     = var.enable_merge ? 1 : 0
  rule      = aws_cloudwatch_event_rule.cycle_failed[0].name
  target_id = "ops"
  arn       = aws_sns_topic.ops.arn
  input_transformer {
    input_paths = {
      name   = "$.detail.name"
      status = "$.detail.status"
    }
    input_template = "{\"execution_name\":<name>,\"status\":<status>,\"state_machine_name\":\"${local.cycle_name}\"}"
  }
  depends_on = [aws_sns_topic_policy.ops]
}

resource "aws_cloudwatch_metric_alarm" "cycle_no_success" {
  count               = var.enable_merge && var.cycle_schedule_enabled ? 1 : 0
  alarm_name          = "${local.cycle_name}-no-success"
  alarm_description   = "No completed MarkSuccess in twenty minutes; busy exits do not count."
  namespace           = local.cycle_metric_namespace
  metric_name         = "CycleSucceeded"
  statistic           = "Sum"
  period              = 1200
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
  depends_on          = [aws_sns_topic_policy.ops]
}
