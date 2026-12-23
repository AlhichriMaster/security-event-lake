# Daily dbt container Lambda, Step Functions state machine, schedule, and alarms (#32).
# Enforces ADR-4: writes only dbt-owned curated tables/views plus ops.run_log in sec-<env>-dbt.
locals {
  dbt_name = "${var.name_prefix}-${var.env}-daily-dbt"
  dbt_arn  = "arn:aws:states:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:stateMachine:${local.dbt_name}"
}

resource "aws_ecr_repository" "dbt" {
  count = var.enable_dbt_job ? 1 : 0

  name                 = "${var.name_prefix}-${var.env}-dbt"
  image_tag_mutability = "MUTABLE"
  force_delete         = var.force_destroy

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = var.kms_key_arn
  }
}

resource "aws_ecr_lifecycle_policy" "dbt" {
  count = var.enable_dbt_job ? 1 : 0

  repository = aws_ecr_repository.dbt[0].name
  policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Expire untagged images after 7 days"
        selection = {
          tagStatus   = "untagged"
          countType   = "sinceImagePushed"
          countUnit   = "days"
          countNumber = 7
        }
        action = {
          type = "expire"
        }
      },
      {
        rulePriority = 2
        description  = "Keep the last 5 tagged images"
        selection = {
          tagStatus     = "tagged"
          tagPrefixList = ["v", "latest", "sha-"]
          countType     = "imageCountMoreThan"
          countNumber   = 5
        }
        action = {
          type = "expire"
        }
      }
    ]
  })
}

resource "aws_cloudwatch_log_group" "dbt" {
  count             = var.enable_dbt_job ? 1 : 0
  name              = "/aws/lambda/${local.dbt_name}"
  retention_in_days = var.normaliser_log_retention_days
}

resource "aws_cloudwatch_log_group" "dbt_start" {
  count             = var.enable_dbt_job ? 1 : 0
  name              = "/aws/lambda/${local.dbt_name}-start"
  retention_in_days = var.normaliser_log_retention_days
}

resource "aws_iam_role" "dbt" {
  count = var.enable_dbt_job ? 1 : 0
  name  = local.dbt_name
  assume_role_policy = templatefile("${path.module}/policies/normaliser-trust.json.tftpl", {
    account_id = data.aws_caller_identity.current.account_id
  })
}

resource "aws_iam_role" "dbt_start" {
  count = var.enable_dbt_job ? 1 : 0
  name  = "${local.dbt_name}-start"
  assume_role_policy = templatefile("${path.module}/policies/normaliser-trust.json.tftpl", {
    account_id = data.aws_caller_identity.current.account_id
  })
}

resource "aws_iam_role_policy" "dbt" {
  count = var.enable_dbt_job ? 1 : 0
  name  = local.dbt_name
  role  = aws_iam_role.dbt[0].id
  policy = templatefile("${path.module}/policies/dbt.json.tftpl", {
    workgroup_arn    = "arn:aws:athena:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:workgroup/${var.dbt_workgroup}"
    glue_arn         = local.glue_arn
    landing_database = aws_glue_catalog_database.landing.name
    staged_database  = local.staged_database
    curated_database = local.curated_database
    ops_database     = local.ops_database
    raw_bucket       = aws_s3_bucket.raw.id
    platform_bucket  = var.platform_bucket
    kms_key_arn      = var.kms_key_arn
    state_table_arn  = aws_dynamodb_table.state[0].arn
    log_group_arn    = aws_cloudwatch_log_group.dbt[0].arn
  })
}

resource "aws_iam_role_policy" "dbt_start" {
  count = var.enable_dbt_job ? 1 : 0
  name  = "${local.dbt_name}-start"
  role  = aws_iam_role.dbt_start[0].id
  policy = templatefile("${path.module}/policies/cycle-start.json.tftpl", {
    state_machine_arn = local.dbt_arn
    log_group_arn     = aws_cloudwatch_log_group.dbt_start[0].arn
  })
}

data "aws_ecr_image" "dbt" {
  count           = var.enable_dbt_job ? 1 : 0
  repository_name = aws_ecr_repository.dbt[0].name
  image_tag       = var.dbt_image_tag
}

resource "aws_lambda_function" "dbt" {
  count         = var.enable_dbt_job ? 1 : 0
  function_name = local.dbt_name
  role          = aws_iam_role.dbt[0].arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.dbt[0].repository_url}@${data.aws_ecr_image.dbt[0].image_digest}"
  architectures = ["x86_64"]
  memory_size   = var.dbt_memory_mb
  timeout       = var.dbt_timeout_seconds

  environment {
    variables = {
      WORKGROUP                         = var.dbt_workgroup
      PLATFORM_BUCKET                   = var.platform_bucket
      LANDING_DB                        = aws_glue_catalog_database.landing.name
      STAGED_DB                         = local.staged_database
      CURATED_DB                        = local.curated_database
      RUN_LOG_TABLE                     = var.run_log_table
      STATE_TABLE                       = aws_dynamodb_table.state[0].name
      ENV_NAME                          = var.env
      HOME                              = "/tmp"
      DBT_PROFILES_DIR                  = "/tmp/dbt-profiles"
      DBT_TARGET_PATH                   = "/tmp/dbt-target"
      DBT_LOG_PATH                      = "/tmp/dbt-logs"
      VACUUM_MAX_SNAPSHOT_AGE_SECONDS   = "604800"
      VACUUM_MIN_SNAPSHOTS_TO_KEEP      = "3"
      VACUUM_MAX_METADATA_FILES_TO_KEEP = "50"
      OPTIMIZE_DATA_FILE_THRESHOLD      = "5"
      OPTIMIZE_DELETE_FILE_THRESHOLD    = "2"
      DBT_SEND_ANONYMOUS_USAGE_STATS    = "false"
    }
  }

  depends_on = [aws_iam_role_policy.dbt, aws_cloudwatch_log_group.dbt]
}

data "archive_file" "dbt_start" {
  count       = var.enable_dbt_job ? 1 : 0
  type        = "zip"
  output_path = "${path.root}/.build/dbt_start.zip"

  dynamic "source" {
    for_each = toset(["pipeline/__init__.py", "pipeline/dbt_job.py"])
    content {
      content  = file("${path.module}/../../../${source.value}")
      filename = source.value
    }
  }
}

resource "aws_lambda_function" "dbt_start" {
  count            = var.enable_dbt_job ? 1 : 0
  function_name    = "${local.dbt_name}-start"
  role             = aws_iam_role.dbt_start[0].arn
  handler          = "pipeline.dbt_job.start_handler"
  runtime          = "python3.13"
  architectures    = ["arm64"]
  memory_size      = 256
  timeout          = 60
  filename         = data.archive_file.dbt_start[0].output_path
  source_code_hash = data.archive_file.dbt_start[0].output_base64sha256

  environment {
    variables = {
      STATE_MACHINE_ARN = local.dbt_arn
    }
  }

  depends_on = [aws_iam_role_policy.dbt_start, aws_cloudwatch_log_group.dbt_start]
}

resource "aws_iam_role" "dbt_machine" {
  count = var.enable_dbt_job ? 1 : 0
  name  = "${local.dbt_name}-machine"
  assume_role_policy = templatefile("${path.module}/policies/cycle-machine-trust.json.tftpl", {
    account_id        = data.aws_caller_identity.current.account_id
    state_machine_arn = local.dbt_arn
  })
}

resource "aws_iam_role_policy" "dbt_machine" {
  count = var.enable_dbt_job ? 1 : 0
  name  = "${local.dbt_name}-machine"
  role  = aws_iam_role.dbt_machine[0].id
  policy = templatefile("${path.module}/policies/dbt-machine.json.tftpl", {
    dbt_function_arn = aws_lambda_function.dbt[0].arn
  })
}

resource "aws_sfn_state_machine" "daily_dbt" {
  count    = var.enable_dbt_job ? 1 : 0
  name     = local.dbt_name
  type     = "STANDARD"
  role_arn = aws_iam_role.dbt_machine[0].arn
  definition = templatefile("${path.module}/../../../orchestration/stepfunctions/daily_dbt.asl.json.tftpl", {
    dbt_function_arn = aws_lambda_function.dbt[0].arn
  })
  depends_on = [aws_iam_role_policy.dbt_machine]
}

resource "aws_cloudwatch_event_rule" "dbt_schedule" {
  count               = var.enable_dbt_job && var.dbt_schedule_enabled ? 1 : 0
  name                = "${local.dbt_name}-schedule"
  description         = "Runs the daily dbt job at 05:00 UTC."
  schedule_expression = var.dbt_schedule_expression
}

resource "aws_cloudwatch_event_target" "dbt_schedule" {
  count     = var.enable_dbt_job && var.dbt_schedule_enabled ? 1 : 0
  rule      = aws_cloudwatch_event_rule.dbt_schedule[0].name
  target_id = "starter"
  arn       = aws_lambda_function.dbt_start[0].arn
  input_transformer {
    input_paths = {
      time = "$.time"
    }
    input_template = "{\"scheduled_time\":<time>}"
  }
  retry_policy {
    maximum_event_age_in_seconds = 3600
    maximum_retry_attempts       = 3
  }
  depends_on = [aws_sfn_state_machine.daily_dbt, aws_lambda_permission.dbt_schedule]
}

resource "aws_lambda_permission" "dbt_schedule" {
  count         = var.enable_dbt_job && var.dbt_schedule_enabled ? 1 : 0
  statement_id  = "AllowDailyDbtSchedule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.dbt_start[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.dbt_schedule[0].arn
}

resource "aws_cloudwatch_metric_alarm" "dbt_failed" {
  count               = var.enable_dbt_job ? 1 : 0
  alarm_name          = "${local.dbt_name}-failed"
  alarm_description   = "Daily dbt Step Functions execution failed."
  namespace           = "AWS/States"
  metric_name         = "ExecutionsFailed"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    StateMachineArn = aws_sfn_state_machine.daily_dbt[0].arn
  }

  alarm_actions = [aws_sns_topic.ops.arn]
  depends_on    = [aws_sns_topic_policy.ops]
}

resource "aws_cloudwatch_metric_alarm" "dbt_lambda_errors" {
  count               = var.enable_dbt_job ? 1 : 0
  alarm_name          = "${local.dbt_name}-errors"
  alarm_description   = "Daily dbt container Lambda failed; check CloudWatch Logs."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.dbt[0].function_name
  }

  alarm_actions = [aws_sns_topic.ops.arn]
  depends_on    = [aws_sns_topic_policy.ops]
}

resource "aws_cloudwatch_metric_alarm" "dbt_timed_out" {
  count               = var.enable_dbt_job ? 1 : 0
  alarm_name          = "${local.dbt_name}-timed-out"
  alarm_description   = "Daily dbt Step Functions execution timed out."
  namespace           = "AWS/States"
  metric_name         = "ExecutionsTimedOut"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    StateMachineArn = aws_sfn_state_machine.daily_dbt[0].arn
  }

  alarm_actions = [aws_sns_topic.ops.arn]
  depends_on    = [aws_sns_topic_policy.ops]
}

resource "aws_cloudwatch_metric_alarm" "dbt_aborted" {
  count               = var.enable_dbt_job ? 1 : 0
  alarm_name          = "${local.dbt_name}-aborted"
  alarm_description   = "Daily dbt Step Functions execution was aborted."
  namespace           = "AWS/States"
  metric_name         = "ExecutionsAborted"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    StateMachineArn = aws_sfn_state_machine.daily_dbt[0].arn
  }

  alarm_actions = [aws_sns_topic.ops.arn]
  depends_on    = [aws_sns_topic_policy.ops]
}

resource "aws_cloudwatch_metric_alarm" "dbt_start_errors" {
  count               = var.enable_dbt_job ? 1 : 0
  alarm_name          = "${local.dbt_name}-start-errors"
  alarm_description   = "Daily dbt starter Lambda failed; check CloudWatch Logs."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.dbt_start[0].function_name
  }

  alarm_actions = [aws_sns_topic.ops.arn]
  depends_on    = [aws_sns_topic_policy.ops]
}

resource "aws_cloudwatch_metric_alarm" "dbt_missed_schedule" {
  count               = var.enable_dbt_job && var.dbt_schedule_enabled ? 1 : 0
  alarm_name          = "${local.dbt_name}-missed-schedule"
  alarm_description   = "No successful daily dbt execution in the last 24 hours."
  namespace           = "AWS/States"
  metric_name         = "ExecutionsSucceeded"
  statistic           = "Sum"
  period              = 86400
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"

  dimensions = {
    StateMachineArn = aws_sfn_state_machine.daily_dbt[0].arn
  }

  alarm_actions = [aws_sns_topic.ops.arn]
  depends_on    = [aws_sns_topic_policy.ops]
}
