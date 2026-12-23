resource "aws_cloudwatch_log_group" "orphan_probe" {
  name              = "/aws/lambda/sec-replay-orphan-probe"
  retention_in_days = 30
}

resource "aws_iam_role" "orphan_probe" {
  name = "sec-replay-orphan-probe"
  assume_role_policy = templatefile("${path.module}/policies/orphan-probe-trust.json.tftpl", {
    account_id = var.security_account_id
  })
}

resource "aws_iam_role_policy" "orphan_probe" {
  name = "sec-replay-orphan-probe"
  role = aws_iam_role.orphan_probe.name
  policy = templatefile("${path.module}/policies/orphan-probe.json.tftpl", {
    region           = var.region
    account_id       = var.security_account_id
    writer_workgroup = module.platform.writer_workgroup
    platform_bucket  = module.platform.platform_bucket
    kms_key_arn      = module.platform.kms_key_arn
    log_group_arn    = aws_cloudwatch_log_group.orphan_probe.arn
  })
}

data "archive_file" "orphan_probe" {
  type        = "zip"
  output_path = "${path.root}/.build/orphan_probe.zip"

  source {
    filename = "tools/__init__.py"
    content  = file("${path.root}/../../../tools/__init__.py")
  }
  source {
    filename = "tools/recovery/__init__.py"
    content  = file("${path.root}/../../../tools/recovery/__init__.py")
  }
  source {
    filename = "tools/recovery/orphan_probe.py"
    content  = file("${path.root}/../../../tools/recovery/orphan_probe.py")
  }
}

resource "aws_lambda_function" "orphan_probe" {
  function_name    = "sec-replay-orphan-probe"
  role             = aws_iam_role.orphan_probe.arn
  filename         = data.archive_file.orphan_probe.output_path
  source_code_hash = data.archive_file.orphan_probe.output_base64sha256
  handler          = "tools.recovery.orphan_probe.lambda_handler"
  runtime          = "python3.13"
  architectures    = ["arm64"]
  memory_size      = 128
  timeout          = 10

  environment {
    variables = { WORKGROUP = module.platform.writer_workgroup }
  }

  depends_on = [aws_iam_role_policy.orphan_probe]
}
