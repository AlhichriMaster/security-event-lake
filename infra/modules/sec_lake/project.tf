# Project (#20, docs/plan.md 5.3 and 7.3): Iceberg detections and alerts rebuilt
# from the state table by an idempotent MERGE. Only security-live enables it.
locals {
  project_name     = "${var.name_prefix}-${var.env}-project"
  curated_database = "${var.name_prefix}_${var.env}_curated"
  projection       = jsondecode(file("${path.module}/../../../pipeline/projection.json"))
  # Iceberg types per table, by projection.json type: json values are stored as
  # strings, and a list of strings takes the next free field id for its element.
  projection_iceberg_types = {
    for name, spec in local.projection : name => {
      string    = "string"
      int       = "int"
      timestamp = "timestamp"
      json      = "string"
      "array<string>" = {
        type             = "list"
        element-id       = length(spec.columns) + 1
        element          = "string"
        element-required = false
      }
    }
  }
  # The NDJSON batch tables read every scalar as a string, except integers.
  projection_batch_types = { string = "string", json = "string", timestamp = "string", int = "int", "array<string>" = "array<string>" }
}

resource "aws_glue_catalog_database" "curated" {
  count = var.enable_merge ? 1 : 0
  name  = local.curated_database
}

resource "aws_glue_catalog_table" "projection" {
  for_each = var.enable_merge ? local.projection : {}

  name          = each.key
  database_name = aws_glue_catalog_database.curated[0].name
  open_table_format_input {
    iceberg_input {
      metadata_operation = "CREATE"
      version            = "2"
      iceberg_table_input {
        location = "s3://${var.platform_bucket}/warehouse/${local.curated_database}/${each.key}"
        schema {
          schema_id = 0
          type      = "struct"
          dynamic "fields" {
            for_each = each.value.columns
            content {
              id       = fields.key + 1
              name     = fields.value.name
              type     = jsonencode(local.projection_iceberg_types[each.key][fields.value.type])
              required = false
            }
          }
        }
        partition_spec {
          fields {
            field_id  = 1000
            name      = each.value.partition.name
            source_id = index([for column in each.value.columns : column.name], each.value.partition.column) + 1
            transform = each.value.partition.transform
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

# Staged rows of one Project run, read only through `WHERE batch = '<id>'`.
resource "aws_glue_catalog_table" "projection_batch" {
  for_each = var.enable_merge ? local.projection : {}

  name          = "${each.key}_batch"
  database_name = aws_glue_catalog_database.curated[0].name
  table_type    = "EXTERNAL_TABLE"

  parameters = {
    "EXTERNAL"                  = "TRUE"
    "classification"            = "json"
    "projection.enabled"        = "true"
    "projection.batch.type"     = "injected"
    "storage.location.template" = "s3://${var.platform_bucket}/projection/${each.key}/batch=$${batch}/"
  }

  partition_keys {
    name = "batch"
    type = "string"
  }

  storage_descriptor {
    location      = "s3://${var.platform_bucket}/projection/${each.key}/"
    input_format  = "org.apache.hadoop.mapred.TextInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"

    ser_de_info {
      serialization_library = "org.openx.data.jsonserde.JsonSerDe"
    }

    dynamic "columns" {
      for_each = each.value.columns
      content {
        name = columns.value.name
        type = local.projection_batch_types[columns.value.type]
      }
    }
  }
}

resource "aws_cloudwatch_log_group" "project" {
  count             = var.enable_merge ? 1 : 0
  name              = "/aws/lambda/${local.project_name}"
  retention_in_days = var.normaliser_log_retention_days
}

resource "aws_iam_role" "project" {
  count = var.enable_merge ? 1 : 0
  name  = local.project_name
  assume_role_policy = templatefile("${path.module}/policies/normaliser-trust.json.tftpl", {
    account_id = data.aws_caller_identity.current.account_id
  })
}

# Each Sid in project.json.tftpl has one purpose:
# Occurrences / Alerts: read items and clear their project_pending flag.
# StateMarkers: the cycle-claim fence and the projected_through marker.
# ProjectIndex: find queued items (keys only).
# WriterQueries: MERGE and run_log INSERT only in the writer workgroup.
# CatalogRead: resolve the curated tables, their batch tables and run_log.
# CatalogCommit: commit Iceberg snapshots of detections, alerts and run_log only.
# ProjectionBatches: stage NDJSON rows and let Athena read them.
# PlatformObjects / PlatformList: Iceberg data and metadata and writer results.
# BucketLocations, LakeKey, OpsAlert, Logs: as for merge.
resource "aws_iam_role_policy" "project" {
  count = var.enable_merge ? 1 : 0
  name  = local.project_name
  role  = aws_iam_role.project[0].id
  policy = templatefile("${path.module}/policies/project.json.tftpl", {
    state_table_arn  = aws_dynamodb_table.state[0].arn
    workgroup_arn    = "arn:aws:athena:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:workgroup/${var.writer_workgroup}"
    glue_arn         = local.glue_arn
    curated_database = local.curated_database
    ops_database     = local.ops_database
    platform_bucket  = var.platform_bucket
    kms_key_arn      = var.kms_key_arn
    ops_topic_arn    = aws_sns_topic.ops.arn
    log_group_arn    = aws_cloudwatch_log_group.project[0].arn
  })
}

data "archive_file" "project" {
  count       = var.enable_merge ? 1 : 0
  type        = "zip"
  output_path = "${path.root}/.build/project.zip"
  dynamic "source" {
    for_each = toset(["pipeline/__init__.py", "pipeline/project.py", "pipeline/projection.json", "pipeline/alerts.py", "pipeline/detect.py", "pipeline/cycle.py", "pipeline/merge.py", "pipeline/merge_sql.py", "ingestion/normaliser/schemas.json"])
    content {
      content  = file("${path.module}/../../../${source.value}")
      filename = source.value
    }
  }
}

resource "aws_lambda_function" "project" {
  count         = var.enable_merge ? 1 : 0
  function_name = local.project_name
  role          = aws_iam_role.project[0].arn
  handler       = "pipeline.project.lambda_handler"
  runtime       = "python3.13"
  architectures = ["arm64"]
  memory_size   = 256
  timeout       = 300
  # One writer of the projections: a run still going blocks the next one.
  reserved_concurrent_executions = 1
  filename                       = data.archive_file.project[0].output_path
  source_code_hash               = data.archive_file.project[0].output_base64sha256
  environment {
    variables = {
      STATE_TABLE     = aws_dynamodb_table.state[0].name
      WORKGROUP       = var.writer_workgroup
      CURATED_DB      = aws_glue_catalog_database.curated[0].name
      RUN_LOG_TABLE   = var.run_log_table
      OPS_TOPIC_ARN   = aws_sns_topic.ops.arn
      PLATFORM_BUCKET = var.platform_bucket
      LAKE_KEY_ARN    = var.kms_key_arn
    }
  }
  depends_on = [
    aws_cloudwatch_log_group.project,
    aws_iam_role_policy.project,
    aws_glue_catalog_table.projection,
    aws_glue_catalog_table.projection_batch,
  ]
}
