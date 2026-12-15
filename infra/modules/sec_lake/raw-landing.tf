resource "aws_s3_bucket_notification" "raw" {
  bucket      = aws_s3_bucket.raw.id
  eventbridge = true
}

resource "aws_cloudwatch_event_rule" "raw_cloudtrail" {
  name           = "${var.name_prefix}-${var.env}-raw-cloudtrail"
  event_bus_name = "default"
  # Narrow the plan's */CloudTrail/* to exclude digests and folder markers.
  event_pattern = templatefile("${path.module}/policies/raw-cloudtrail-pattern.json.tftpl", {
    bucket_name = aws_s3_bucket.raw.id
  })
}

resource "aws_cloudwatch_event_rule" "raw_guardduty" {
  name           = "${var.name_prefix}-${var.env}-raw-guardduty"
  event_bus_name = "default"
  event_pattern = templatefile("${path.module}/policies/raw-guardduty-pattern.json.tftpl", {
    bucket_name = aws_s3_bucket.raw.id
  })
}

resource "aws_sqs_queue" "raw_objects" {
  name                       = "${var.name_prefix}-${var.env}-raw-objects"
  sqs_managed_sse_enabled    = true
  message_retention_seconds  = 1209600
  visibility_timeout_seconds = var.raw_queue_visibility_timeout_seconds

  # Retain the backlog for 14 days while the normaliser is not yet deployed.
  # SSE-SQS avoids additional EventBridge permissions on a customer KMS key.
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.raw_objects_dlq.arn
    maxReceiveCount     = 3
  })
}

resource "aws_sqs_queue" "raw_objects_dlq" {
  name                      = "${var.name_prefix}-${var.env}-raw-objects-dlq"
  sqs_managed_sse_enabled   = true
  message_retention_seconds = 1209600
}

resource "aws_sqs_queue_redrive_allow_policy" "raw_objects_dlq" {
  queue_url = aws_sqs_queue.raw_objects_dlq.id
  redrive_allow_policy = jsonencode({
    redrivePermission = "byQueue"
    sourceQueueArns   = [aws_sqs_queue.raw_objects.arn]
  })
}

resource "aws_sqs_queue_policy" "raw_objects" {
  queue_url = aws_sqs_queue.raw_objects.id
  policy = templatefile("${path.module}/policies/raw-objects-queue.json.tftpl", {
    queue_arn          = aws_sqs_queue.raw_objects.arn
    rule_arn           = aws_cloudwatch_event_rule.raw_cloudtrail.arn
    guardduty_rule_arn = aws_cloudwatch_event_rule.raw_guardduty.arn
  })
}

resource "aws_sqs_queue_policy" "raw_objects_dlq" {
  queue_url = aws_sqs_queue.raw_objects_dlq.id
  policy = templatefile("${path.module}/policies/raw-objects-dlq.json.tftpl", {
    queue_arn          = aws_sqs_queue.raw_objects_dlq.arn
    rule_arn           = aws_cloudwatch_event_rule.raw_cloudtrail.arn
    guardduty_rule_arn = aws_cloudwatch_event_rule.raw_guardduty.arn
  })
}

resource "aws_cloudwatch_event_target" "raw_objects" {
  rule           = aws_cloudwatch_event_rule.raw_cloudtrail.name
  event_bus_name = "default"
  target_id      = "${var.name_prefix}-${var.env}-raw-objects"
  arn            = aws_sqs_queue.raw_objects.arn

  retry_policy {
    maximum_event_age_in_seconds = 86400
    maximum_retry_attempts       = 185
  }

  dead_letter_config {
    arn = aws_sqs_queue.raw_objects_dlq.arn
  }

  depends_on = [
    aws_sqs_queue_policy.raw_objects,
    aws_sqs_queue_policy.raw_objects_dlq,
  ]
}

resource "aws_cloudwatch_event_target" "raw_guardduty" {
  rule           = aws_cloudwatch_event_rule.raw_guardduty.name
  event_bus_name = "default"
  target_id      = "${var.name_prefix}-${var.env}-raw-guardduty-objects"
  arn            = aws_sqs_queue.raw_objects.arn

  retry_policy {
    maximum_event_age_in_seconds = 86400
    maximum_retry_attempts       = 185
  }

  dead_letter_config {
    arn = aws_sqs_queue.raw_objects_dlq.arn
  }

  depends_on = [
    aws_sqs_queue_policy.raw_objects,
    aws_sqs_queue_policy.raw_objects_dlq,
  ]
}
