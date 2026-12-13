resource "aws_iam_role" "normaliser" {
  name = "${var.name_prefix}-${var.env}-normaliser"
  assume_role_policy = templatefile("${path.module}/policies/normaliser-trust.json.tftpl", {
    account_id = data.aws_caller_identity.current.account_id
  })
}

resource "aws_iam_role_policy" "normaliser" {
  name = "${var.name_prefix}-${var.env}-normaliser"
  role = aws_iam_role.normaliser.id
  policy = templatefile("${path.module}/policies/normaliser.json.tftpl", {
    raw_bucket_arn     = aws_s3_bucket.raw.arn
    landing_bucket_arn = aws_s3_bucket.landing.arn
    kms_key_arn        = var.kms_key_arn
    queue_arn          = aws_sqs_queue.raw_objects.arn
    log_group_arn      = aws_cloudwatch_log_group.normaliser.arn
  })
}

resource "aws_cloudwatch_log_group" "normaliser" {
  name              = "/aws/lambda/${var.name_prefix}-${var.env}-normaliser"
  retention_in_days = var.normaliser_log_retention_days
}

data "archive_file" "normaliser" {
  type        = "zip"
  source_dir  = "${path.module}/../../../ingestion/normaliser"
  output_path = "${path.root}/.build/normaliser.zip"
  excludes    = ["__pycache__", "__pycache__/**", ".gitkeep"]
}

resource "aws_lambda_function" "normaliser" {
  function_name    = "${var.name_prefix}-${var.env}-normaliser"
  role             = aws_iam_role.normaliser.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.13"
  architectures    = ["arm64"]
  memory_size      = var.normaliser_memory_mb
  timeout          = var.normaliser_timeout_seconds
  layers           = var.normaliser_layer_arns
  filename         = data.archive_file.normaliser.output_path
  source_code_hash = data.archive_file.normaliser.output_base64sha256

  environment {
    variables = {
      LANDING_BUCKET     = aws_s3_bucket.landing.id
      DATA_ORIGIN        = var.data_origin
      NORMALISER_VERSION = data.archive_file.normaliser.output_base64sha256
    }
  }

  depends_on = [aws_cloudwatch_log_group.normaliser, aws_iam_role_policy.normaliser]
}

resource "aws_lambda_event_source_mapping" "normaliser" {
  event_source_arn                   = aws_sqs_queue.raw_objects.arn
  function_name                      = aws_lambda_function.normaliser.arn
  batch_size                         = 10
  maximum_batching_window_in_seconds = 0
  function_response_types            = ["ReportBatchItemFailures"]
  enabled                            = true

  scaling_config {
    maximum_concurrency = 2
  }

  depends_on = [
    aws_iam_role_policy.normaliser,
    aws_s3_bucket_policy.landing,
    aws_s3_bucket_ownership_controls.landing,
    aws_s3_bucket_server_side_encryption_configuration.landing,
  ]
}
