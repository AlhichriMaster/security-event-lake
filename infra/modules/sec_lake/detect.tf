locals {
  detect_name   = "${var.name_prefix}-${var.env}-detect"
  detection_dir = "${path.module}/../../../detections"
  # Rules are YAML for people and JSON for the Lambda: Terraform decodes every
  # detections/rules/*.yaml and inlines its SQL, so the Lambda needs no YAML
  # parser and any rule or SQL change redeploys it. CI validates the YAML
  # against detections/rule.schema.json.
  detection_rules = [
    for rule_file in sort(fileset("${local.detection_dir}/rules", "*.yaml")) : merge(
      yamldecode(file("${local.detection_dir}/rules/${rule_file}")),
      { sql_text = file("${local.detection_dir}/${yamldecode(file("${local.detection_dir}/rules/${rule_file}")).sql}") }
    )
  ]
}

resource "aws_cloudwatch_log_group" "detect" {
  count             = var.enable_merge ? 1 : 0
  name              = "/aws/lambda/${local.detect_name}"
  retention_in_days = var.normaliser_log_retention_days
}

resource "aws_iam_role" "detect" {
  count = var.enable_merge ? 1 : 0
  name  = local.detect_name
  assume_role_policy = templatefile("${path.module}/policies/normaliser-trust.json.tftpl", {
    account_id = data.aws_caller_identity.current.account_id
  })
}

# Rule queries read staged tables and curated enrichment views; occurrences live in the state table.
resource "aws_iam_role_policy" "detect" {
  count = var.enable_merge ? 1 : 0
  name  = local.detect_name
  role  = aws_iam_role.detect[0].id
  policy = templatefile("${path.module}/policies/detect.json.tftpl", {
    workgroup_arn    = "arn:aws:athena:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:workgroup/${var.writer_workgroup}"
    glue_arn         = local.glue_arn
    staged_database  = local.staged_database
    curated_database = local.curated_database
    platform_bucket  = var.platform_bucket
    kms_key_arn      = var.kms_key_arn
    state_table_arn  = aws_dynamodb_table.state[0].arn
    ops_topic_arn    = aws_sns_topic.ops.arn
    log_group_arn    = aws_cloudwatch_log_group.detect[0].arn
  })
}

data "archive_file" "detect" {
  count       = var.enable_merge ? 1 : 0
  type        = "zip"
  output_path = "${path.root}/.build/detect.zip"
  dynamic "source" {
    for_each = toset(["pipeline/__init__.py", "pipeline/detect.py", "pipeline/cycle.py", "pipeline/merge.py", "pipeline/merge_sql.py", "ingestion/normaliser/schemas.json"])
    content {
      content  = file("${path.module}/../../../${source.value}")
      filename = source.value
    }
  }
  source {
    content  = jsonencode(local.detection_rules)
    filename = "detections/rules.json"
  }
}

resource "aws_lambda_function" "detect" {
  count            = var.enable_merge ? 1 : 0
  function_name    = local.detect_name
  role             = aws_iam_role.detect[0].arn
  handler          = "pipeline.detect.lambda_handler"
  runtime          = "python3.13"
  architectures    = ["arm64"]
  memory_size      = 256
  timeout          = 300
  filename         = data.archive_file.detect[0].output_path
  source_code_hash = data.archive_file.detect[0].output_base64sha256
  environment {
    variables = {
      WORKGROUP               = var.writer_workgroup
      STAGED_DB               = aws_glue_catalog_database.staged[0].name
      CURATED_DB              = aws_glue_catalog_database.curated[0].name
      STATE_TABLE             = aws_dynamodb_table.state[0].name
      OPS_TOPIC_ARN           = aws_sns_topic.ops.arn
      DETECTION_HORIZON_HOURS = tostring(var.detection_horizon_hours)
    }
  }
  depends_on = [aws_iam_role_policy.detect, aws_cloudwatch_log_group.detect]
}
