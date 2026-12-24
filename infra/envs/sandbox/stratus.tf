resource "aws_iam_role" "stratus_runner" {
  name                 = var.stratus_runner_role_name
  description          = "Stratus Red Team sandbox runner; session names must start with stratus-."
  max_session_duration = 3600

  assume_role_policy = templatefile("${path.module}/policies/stratus-runner-trust.json.tftpl", {
    sandbox_account_id          = var.sandbox_account_id
    sso_admin_role_name_pattern = var.sso_admin_role_name_pattern
  })
}

resource "aws_iam_role_policy_attachment" "stratus_runner_admin" {
  role       = aws_iam_role.stratus_runner.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_role_policy" "protect_identity" {
  name = "protect-identity"
  role = aws_iam_role.stratus_runner.name

  policy = templatefile("${path.module}/policies/stratus-runner-protect.json.tftpl", {
    sandbox_account_id          = var.sandbox_account_id
    region                      = var.region
    runner_role_arn             = aws_iam_role.stratus_runner.arn
    ci_plan_role_name           = var.ci_plan_role_name
    iam_snapshot_read_role_name = var.iam_snapshot_read_role_name
    normal_activity_role_name   = var.normal_activity_function_name
  })
}
