# One customer-managed key per deployment (docs/plan.md 4.2). The root-account
# statement delegates use of the key to IAM policies; service principals that
# cannot use IAM (CloudTrail, GuardDuty export) are added by the stacks that
# need them through var.additional_kms_policy_documents.
data "aws_iam_policy_document" "kms" {
  source_policy_documents = var.additional_kms_policy_documents

  statement {
    sid       = "AccountAdministration"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }
}

resource "aws_kms_key" "lake" {
  description             = "${var.name_prefix}-${var.env} lake encryption key"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.kms.json
}

resource "aws_kms_alias" "lake" {
  name          = "alias/${var.name_prefix}-${var.env}-lake"
  target_key_id = aws_kms_key.lake.key_id
}
