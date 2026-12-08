# The organization budget (docs/plan.md 9.3), created by hand during bootstrap
# and adopted here. Budgets for linked accounts live in the management account.
import {
  to = aws_budgets_budget.monthly
  id = "${var.management_account_id}:${var.budget_name}"
}

resource "aws_budgets_budget" "monthly" {
  name         = var.budget_name
  budget_type  = "COST"
  limit_amount = var.budget_limit_usd
  limit_unit   = "USD"
  time_unit    = "MONTHLY"
  metrics      = ["UnblendedCost"]

  # The account's default billing view, as set when the budget was created.
  billing_view_arn = "arn:aws:billing::${var.management_account_id}:billingview/primary"

  filter_expression {
    dimensions {
      key = "LINKED_ACCOUNT"
      values = [
        var.management_account_id,
        var.security_account_id,
        var.sandbox_account_id,
      ]
    }
  }

  notification {
    notification_type          = "FORECASTED"
    comparison_operator        = "GREATER_THAN"
    threshold                  = 85
    threshold_type             = "PERCENTAGE"
    subscriber_email_addresses = var.budget_alert_emails
  }

  notification {
    notification_type          = "ACTUAL"
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    subscriber_email_addresses = var.budget_alert_emails
  }
}
