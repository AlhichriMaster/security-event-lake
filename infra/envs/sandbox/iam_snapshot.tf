resource "aws_iam_role" "iam_snapshot_read" {
  count = var.security_account_id != null ? 1 : 0

  name        = var.iam_snapshot_read_role_name
  description = "Read-only IAM inventory collector assumed by security's iam-snapshot Lambda."
  assume_role_policy = templatefile("${path.module}/policies/iam-snapshot-trust.json.tftpl", {
    security_account_id           = var.security_account_id
    iam_snapshot_lambda_role_name = var.iam_snapshot_lambda_role_name
  })
}

resource "aws_iam_role_policy" "iam_snapshot_read_policy" {
  count = var.security_account_id != null ? 1 : 0

  name   = "iam-snapshot-read"
  role   = aws_iam_role.iam_snapshot_read[0].name
  policy = file("${path.module}/policies/iam-snapshot-read.json")
}
