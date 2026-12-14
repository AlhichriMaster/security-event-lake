# Only security-live enables #16. The replay stack remains unchanged (#22).
locals {
  staged_database = "${var.name_prefix}_${var.env}_staged"
  ops_database    = split(".", var.run_log_table)[0]
  staged_columns = {
    for name, columns in local.event_columns : name => concat(columns, [
      { name = "_staged_at", type = "timestamp" }
    ])
  }
  iceberg_types = { string = "string", boolean = "boolean", int = "int", bigint = "long", double = "double", timestamp = "timestamp" }
  glue_arn      = "arn:aws:glue:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}"
}

resource "aws_glue_catalog_database" "staged" {
  count = var.enable_merge ? 1 : 0
  name  = local.staged_database
}

# Cached AWS provider 6.75.0 has expandIcebergPartitionSpec and
# expandCreateIcebergTableInput; this is the same interface as platform/run_log.
resource "aws_glue_catalog_table" "staged" {
  for_each = var.enable_merge ? local.staged_columns : {}

  name          = each.key
  database_name = aws_glue_catalog_database.staged[0].name
  open_table_format_input {
    iceberg_input {
      metadata_operation = "CREATE"
      version            = "2"
      iceberg_table_input {
        location = "s3://${var.platform_bucket}/warehouse/${local.staged_database}/${each.key}"
        schema {
          schema_id = 0
          type      = "struct"
          dynamic "fields" {
            for_each = each.value
            content {
              id       = fields.key + 1
              name     = fields.value.name
              type     = jsonencode(local.iceberg_types[fields.value.type])
              required = false
            }
          }
        }
        partition_spec {
          fields {
            field_id  = 1000
            name      = "event_time_day"
            source_id = index([for column in each.value : column.name], "event_time") + 1
            transform = "day"
          }
        }
        properties = {
          "format-version"                  = "2"
          "write.format.default"            = "parquet"
          "write.parquet.compression-codec" = "zstd"
        }
      }
    }
  }
}

resource "aws_dynamodb_table" "state" {
  count                       = var.enable_merge ? 1 : 0
  name                        = "${var.name_prefix}-${var.env}-state"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "PK"
  range_key                   = "SK"
  deletion_protection_enabled = var.env == "live" && var.state_deletion_protection_enabled
  attribute {
    name = "PK"
    type = "S"
  }
  attribute {
    name = "SK"
    type = "S"
  }
  # Alert indexes (#19, docs/plan.md 7.3): all sparse and KEYS_ONLY. Index reads
  # are eventually consistent, so the alerts Lambda re-reads every item it finds.
  dynamic "attribute" {
    for_each = ["assign_pending", "open_dedup_key", "last_seen", "alert_id", "notify_pending", "notify_since"]
    content {
      name = attribute.value
      type = "S"
    }
  }
  global_secondary_index {
    name = "assign_pending"
    key_schema {
      attribute_name = "assign_pending"
      key_type       = "HASH"
    }
    key_schema {
      attribute_name = "SK"
      key_type       = "RANGE"
    }
    projection_type = "KEYS_ONLY"
  }
  global_secondary_index {
    name = "open_by_dedup"
    key_schema {
      attribute_name = "open_dedup_key"
      key_type       = "HASH"
    }
    key_schema {
      attribute_name = "last_seen"
      key_type       = "RANGE"
    }
    projection_type = "KEYS_ONLY"
  }
  global_secondary_index {
    name = "by_alert"
    key_schema {
      attribute_name = "alert_id"
      key_type       = "HASH"
    }
    key_schema {
      attribute_name = "SK"
      key_type       = "RANGE"
    }
    projection_type = "KEYS_ONLY"
  }
  global_secondary_index {
    name = "notify_pending"
    key_schema {
      attribute_name = "notify_pending"
      key_type       = "HASH"
    }
    key_schema {
      attribute_name = "notify_since"
      key_type       = "RANGE"
    }
    projection_type = "KEYS_ONLY"
  }
  point_in_time_recovery {
    enabled = true
  }
  server_side_encryption {
    enabled     = true
    kms_key_arn = var.kms_key_arn
  }
}

resource "aws_cloudwatch_log_group" "merge" {
  count             = var.enable_merge ? 1 : 0
  name              = "/aws/lambda/${var.name_prefix}-${var.env}-merge"
  retention_in_days = var.normaliser_log_retention_days
}

resource "aws_iam_role" "merge" {
  count = var.enable_merge ? 1 : 0
  name  = "${var.name_prefix}-${var.env}-merge"
  assume_role_policy = templatefile("${path.module}/policies/normaliser-trust.json.tftpl", {
    account_id = data.aws_caller_identity.current.account_id
  })
}

# Each Sid in merge.json.tftpl has one purpose:
# WriterQueries: execute, poll, cancel and read results only in the writer workgroup.
# LandingCatalog: resolve projected source tables; no source catalog mutations.
# StagedCatalog: read Iceberg metadata and commit snapshots for staged/run_log only.
# LandingObjects / LandingList: scan only projected landing objects.
# PlatformObjects / PlatformList: Iceberg data/metadata and writer results only;
# delete and abort permissions allow Athena to clean up unsuccessful writes.
# BucketLocations: Athena locates both buckets without listing other prefixes.
# LakeKey: decrypt inputs and encrypt output objects with the single lake key.
# StateMarker: restrict reads/updates to the STATE partition; code selects SK=STATE.
# OpsAlert: send aggregate failures to the existing ops topic.
# Logs: write streams in the pre-created Lambda log group.
resource "aws_iam_role_policy" "merge" {
  count = var.enable_merge ? 1 : 0
  name  = "${var.name_prefix}-${var.env}-merge"
  role  = aws_iam_role.merge[0].id
  policy = templatefile("${path.module}/policies/merge.json.tftpl", {
    workgroup_arn      = "arn:aws:athena:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:workgroup/${var.writer_workgroup}"
    glue_arn           = local.glue_arn
    landing_database   = aws_glue_catalog_database.landing.name
    staged_database    = local.staged_database
    ops_database       = local.ops_database
    landing_bucket_arn = aws_s3_bucket.landing.arn
    platform_bucket    = var.platform_bucket
    kms_key_arn        = var.kms_key_arn
    state_table_arn    = aws_dynamodb_table.state[0].arn
    ops_topic_arn      = aws_sns_topic.ops.arn
    log_group_arn      = aws_cloudwatch_log_group.merge[0].arn
  })
}

# Explicit sources keep pyarrow, local caches and unrelated cycle steps out.
data "archive_file" "merge" {
  count       = var.enable_merge ? 1 : 0
  type        = "zip"
  output_path = "${path.root}/.build/merge.zip"
  dynamic "source" {
    for_each = toset(["pipeline/__init__.py", "pipeline/merge.py", "pipeline/merge_sql.py", "ingestion/normaliser/schemas.json"])
    content {
      content  = file("${path.module}/../../../${source.value}")
      filename = source.value
    }
  }
}

resource "aws_lambda_function" "merge" {
  count         = var.enable_merge ? 1 : 0
  function_name = "${var.name_prefix}-${var.env}-merge"
  role          = aws_iam_role.merge[0].arn
  handler       = "pipeline.merge.lambda_handler"
  runtime       = "python3.13"
  architectures = ["arm64"]
  memory_size   = 256
  timeout       = 300
  # Serialize manual and cycle invocations to preserve one writer per staged table.
  reserved_concurrent_executions = 1
  filename                       = data.archive_file.merge[0].output_path
  source_code_hash               = data.archive_file.merge[0].output_base64sha256
  environment {
    variables = {
      WORKGROUP           = var.writer_workgroup
      LANDING_DB          = aws_glue_catalog_database.landing.name
      STAGED_DB           = aws_glue_catalog_database.staged[0].name
      RUN_LOG_TABLE       = var.run_log_table
      STATE_TABLE         = aws_dynamodb_table.state[0].name
      OPS_TOPIC_ARN       = aws_sns_topic.ops.arn
      MERGE_INITIAL_START = var.merge_initial_start
      # Wait for the normaliser's maximum runtime plus a write-visibility margin.
      READ_SETTLE_SECONDS = tostring(var.normaliser_timeout_seconds + 60)
    }
  }
  depends_on = [aws_cloudwatch_log_group.merge, aws_iam_role_policy.merge, aws_glue_catalog_table.staged]
  lifecycle {
    precondition {
      condition     = var.writer_workgroup != "" && var.platform_bucket != "" && can(regex("^[a-zA-Z0-9_]+\\.run_log$", var.run_log_table))
      error_message = "Merge requires the platform writer workgroup, bucket and qualified run_log table."
    }
  }
}
