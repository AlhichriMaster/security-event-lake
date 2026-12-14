locals {
  alerts_name = "${var.name_prefix}-${var.env}-alerts"
}

# Alert notifications carry event data (dedup values, evidence ids), so the topic
# is encrypted with the lake key; only the alerts Lambda publishes to it.
resource "aws_sns_topic" "alerts" {
  count             = var.enable_merge ? 1 : 0
  name              = local.alerts_name
  kms_master_key_id = var.kms_key_arn
}

resource "aws_sns_topic_subscription" "alerts_email" {
  for_each = var.enable_merge ? toset(var.alert_emails != null ? var.alert_emails : var.ops_alert_emails) : toset([])

  topic_arn = aws_sns_topic.alerts[0].arn
  protocol  = "email"
  endpoint  = each.value
}

resource "aws_cloudwatch_log_group" "alerts" {
  count             = var.enable_merge ? 1 : 0
  name              = "/aws/lambda/${local.alerts_name}"
  retention_in_days = var.normaliser_log_retention_days
}

resource "aws_iam_role" "alerts" {
  count = var.enable_merge ? 1 : 0
  name  = local.alerts_name
  assume_role_policy = templatefile("${path.module}/policies/normaliser-trust.json.tftpl", {
    account_id = data.aws_caller_identity.current.account_id
  })
}

# Occurrences are read and assigned, never created; alerts are created and
# updated; STATE is only read and checked (the cycle-claim fence).
resource "aws_iam_role_policy" "alerts" {
  count = var.enable_merge ? 1 : 0
  name  = local.alerts_name
  role  = aws_iam_role.alerts[0].id
  policy = templatefile("${path.module}/policies/alerts.json.tftpl", {
    state_table_arn  = aws_dynamodb_table.state[0].arn
    kms_key_arn      = var.kms_key_arn
    alerts_topic_arn = aws_sns_topic.alerts[0].arn
    metric_namespace = local.cycle_metric_namespace
    log_group_arn    = aws_cloudwatch_log_group.alerts[0].arn
  })
}

data "archive_file" "alerts" {
  count       = var.enable_merge ? 1 : 0
  type        = "zip"
  output_path = "${path.root}/.build/alerts.zip"
  dynamic "source" {
    for_each = toset(["pipeline/__init__.py", "pipeline/alerts.py", "pipeline/detect.py", "pipeline/cycle.py", "pipeline/merge.py", "pipeline/merge_sql.py", "ingestion/normaliser/schemas.json"])
    content {
      content  = file("${path.module}/../../../${source.value}")
      filename = source.value
    }
  }
  # Each rule's suppression decides alert grouping.
  source {
    content  = jsonencode(local.detection_rules)
    filename = "detections/rules.json"
  }
}

resource "aws_lambda_function" "alerts" {
  count            = var.enable_merge ? 1 : 0
  function_name    = local.alerts_name
  role             = aws_iam_role.alerts[0].arn
  handler          = "pipeline.alerts.lambda_handler"
  runtime          = "python3.13"
  architectures    = ["arm64"]
  memory_size      = 256
  timeout          = 300
  filename         = data.archive_file.alerts[0].output_path
  source_code_hash = data.archive_file.alerts[0].output_base64sha256
  environment {
    variables = {
      STATE_TABLE      = aws_dynamodb_table.state[0].name
      ALERTS_TOPIC_ARN = aws_sns_topic.alerts[0].arn
      METRIC_NAMESPACE = local.cycle_metric_namespace
    }
  }
  depends_on = [aws_iam_role_policy.alerts, aws_cloudwatch_log_group.alerts]
}

# docs/plan.md 9.1: notify_pending older than ten minutes. Notify publishes the
# oldest still-pending age every cycle; a failing Notify fails the cycle, which
# the cycle alarms report.
resource "aws_cloudwatch_metric_alarm" "notify_pending_stale" {
  count               = var.enable_merge ? 1 : 0
  alarm_name          = "${var.name_prefix}-${var.env}-notify-pending-stale"
  alarm_description   = "An alert has waited more than ten minutes to be notified."
  namespace           = local.cycle_metric_namespace
  metric_name         = "NotifyPendingOldestSeconds"
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 600
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
  ok_actions          = [aws_sns_topic.ops.arn]
  depends_on          = [aws_sns_topic_policy.ops]
}
