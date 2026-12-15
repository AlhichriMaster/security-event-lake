# Weekly MaxMind GeoLite2 CSV refresh and landing external tables (#27, docs/plan.md 6.1, 6.5, 9.3).
locals {
  geoip_refresh_name = "${var.name_prefix}-${var.env}-geoip-refresh"
  geoip_secret_name  = "${var.name_prefix}-${var.env}-maxmind-geolite2"
  geoip_tables = {
    geoip_city_blocks_ipv4 = {
      prefix  = "geoip/city_blocks_ipv4"
      columns = jsondecode(file("${path.module}/../../../ingestion/geoip_refresh/city_blocks_schema.json"))
    }
    geoip_city_locations_en = {
      prefix  = "geoip/city_locations_en"
      columns = jsondecode(file("${path.module}/../../../ingestion/geoip_refresh/city_locations_schema.json"))
    }
    geoip_asn_blocks_ipv4 = {
      prefix  = "geoip/asn_blocks_ipv4"
      columns = jsondecode(file("${path.module}/../../../ingestion/geoip_refresh/asn_blocks_schema.json"))
    }
  }
}

resource "aws_glue_catalog_table" "geoip" {
  for_each = local.geoip_tables

  name          = each.key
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
    "storage.location.template"            = "s3://${aws_s3_bucket.raw.id}/${each.value.prefix}/ingest_date=$${ingest_date}/"
  }

  partition_keys {
    name = "ingest_date"
    type = "string"
  }

  storage_descriptor {
    location      = "s3://${aws_s3_bucket.raw.id}/${each.value.prefix}/"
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
      for_each = each.value.columns
      content {
        name = columns.value.name
        type = columns.value.type
      }
    }
  }
}

resource "aws_secretsmanager_secret" "maxmind_geolite2" {
  count = var.enable_geoip_refresh ? 1 : 0

  name                    = local.geoip_secret_name
  description             = "MaxMind GeoLite2 account_id and license_key JSON secret for weekly geoip_refresh."
  kms_key_id              = var.kms_key_arn
  recovery_window_in_days = var.force_destroy ? 0 : 7
}

resource "aws_cloudwatch_log_group" "geoip_refresh" {
  count = var.enable_geoip_refresh ? 1 : 0

  name              = "/aws/lambda/${local.geoip_refresh_name}"
  retention_in_days = var.normaliser_log_retention_days
}

resource "aws_iam_role" "geoip_refresh" {
  count = var.enable_geoip_refresh ? 1 : 0

  name = local.geoip_refresh_name
  assume_role_policy = templatefile("${path.module}/policies/normaliser-trust.json.tftpl", {
    account_id = data.aws_caller_identity.current.account_id
  })
}

resource "aws_iam_role_policy" "geoip_refresh" {
  count = var.enable_geoip_refresh ? 1 : 0

  name = local.geoip_refresh_name
  role = aws_iam_role.geoip_refresh[0].id
  policy = templatefile("${path.module}/policies/geoip-refresh.json.tftpl", {
    secret_arn     = aws_secretsmanager_secret.maxmind_geolite2[0].arn
    raw_bucket_arn = aws_s3_bucket.raw.arn
    kms_key_arn    = var.kms_key_arn
    ops_topic_arn  = aws_sns_topic.ops.arn
    log_group_arn  = aws_cloudwatch_log_group.geoip_refresh[0].arn
  })
}

data "archive_file" "geoip_refresh" {
  count = var.enable_geoip_refresh ? 1 : 0

  type        = "zip"
  source_dir  = "${path.module}/../../../ingestion/geoip_refresh"
  output_path = "${path.root}/.build/geoip_refresh.zip"
  excludes    = ["__pycache__", "__pycache__/**", ".gitkeep"]
}

resource "aws_lambda_function" "geoip_refresh" {
  count = var.enable_geoip_refresh ? 1 : 0

  function_name    = local.geoip_refresh_name
  role             = aws_iam_role.geoip_refresh[0].arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.13"
  architectures    = ["arm64"]
  memory_size      = 1024
  timeout          = 300
  filename         = data.archive_file.geoip_refresh[0].output_path
  source_code_hash = data.archive_file.geoip_refresh[0].output_base64sha256

  ephemeral_storage {
    size = 1024
  }

  environment {
    variables = {
      RAW_BUCKET    = aws_s3_bucket.raw.id
      KMS_KEY_ARN   = var.kms_key_arn
      SECRET_ARN    = aws_secretsmanager_secret.maxmind_geolite2[0].arn
      DATA_ORIGIN   = var.data_origin
      OPS_TOPIC_ARN = aws_sns_topic.ops.arn
    }
  }

  depends_on = [aws_cloudwatch_log_group.geoip_refresh, aws_iam_role_policy.geoip_refresh]
}

resource "aws_cloudwatch_metric_alarm" "geoip_refresh_errors" {
  count = var.enable_geoip_refresh ? 1 : 0

  alarm_name          = "${local.geoip_refresh_name}-errors"
  alarm_description   = "Weekly GeoLite2 refresh Lambda failed."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.geoip_refresh[0].function_name
  }

  alarm_actions = [aws_sns_topic.ops.arn]
  ok_actions    = [aws_sns_topic.ops.arn]

  depends_on = [aws_sns_topic_policy.ops]
}

resource "aws_cloudwatch_event_rule" "geoip_refresh_schedule" {
  count = var.enable_geoip_refresh && var.geoip_refresh_schedule_enabled ? 1 : 0

  name                = "${local.geoip_refresh_name}-schedule"
  description         = "Runs the weekly MaxMind GeoLite2 CSV refresh."
  schedule_expression = var.geoip_refresh_schedule_expression
}

resource "aws_cloudwatch_event_target" "geoip_refresh_schedule" {
  count = var.enable_geoip_refresh && var.geoip_refresh_schedule_enabled ? 1 : 0

  rule      = aws_cloudwatch_event_rule.geoip_refresh_schedule[0].name
  target_id = "geoip-refresh"
  arn       = aws_lambda_function.geoip_refresh[0].arn

  retry_policy {
    maximum_event_age_in_seconds = 3600
    maximum_retry_attempts       = 2
  }

  depends_on = [aws_lambda_permission.geoip_refresh_schedule]
}

resource "aws_lambda_permission" "geoip_refresh_schedule" {
  count = var.enable_geoip_refresh && var.geoip_refresh_schedule_enabled ? 1 : 0

  statement_id  = "AllowGeoipRefreshSchedule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.geoip_refresh[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.geoip_refresh_schedule[0].arn
}
