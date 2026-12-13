data "aws_caller_identity" "current" {}

resource "aws_sns_topic" "ops" {
  name = "${var.name_prefix}-${var.env}-ops"
  # Alarm text contains no event data. Encryption would require a customer key
  # whose policy permits cloudwatch.amazonaws.com to publish encrypted alarms.
}

resource "aws_sns_topic_policy" "ops" {
  arn = aws_sns_topic.ops.arn
  policy = templatefile("${path.module}/policies/ops-topic.json.tftpl", {
    topic_arn             = aws_sns_topic.ops.arn
    account_id            = data.aws_caller_identity.current.account_id
    enable_cycle          = var.enable_merge
    cycle_failed_rule_arn = "arn:aws:events:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:rule/${var.name_prefix}-${var.env}-cycle-failed"
  })
}

resource "aws_sns_topic_subscription" "ops_email" {
  for_each = toset(var.ops_alert_emails)

  topic_arn = aws_sns_topic.ops.arn
  protocol  = "email"
  endpoint  = each.value
}

resource "aws_cloudwatch_metric_alarm" "raw_objects_dlq_not_empty" {
  alarm_name          = "${var.name_prefix}-${var.env}-raw-objects-dlq-not-empty"
  alarm_description   = "Raw object processing or EventBridge delivery failures are waiting in the DLQ."
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    QueueName = aws_sqs_queue.raw_objects_dlq.name
  }

  alarm_actions = [aws_sns_topic.ops.arn]
  ok_actions    = [aws_sns_topic.ops.arn]

  depends_on = [aws_sns_topic_policy.ops]
}
