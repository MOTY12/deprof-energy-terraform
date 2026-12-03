resource "aws_budgets_budget" "monthly" {
  for_each     = var.budgets
  name         = "${local.prefix}-${each.key}-monthly"
  account_id   = var.expected_account_id
  budget_type  = "COST"
  limit_amount = tostring(each.value.monthly_limit_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  dynamic "cost_filter" {
    for_each = each.value.cost_filters
    content {
      name   = cost_filter.key
      values = cost_filter.value
    }
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = each.value.actual_percent
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = each.value.email_addresses
  }
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = each.value.forecast_percent
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = each.value.email_addresses
  }
}
