locals {
  lambda_failure_roles = {
    remediation = aws_iam_role.remediate_findings.id
    config      = aws_iam_role.config_rule.id
  }
}

resource "aws_sqs_queue" "failures" {
  for_each                  = toset(["remediation", "config", "eventbridge"])
  name                      = "${local.prefix}-${each.key}-failures"
  message_retention_seconds = 1209600
  kms_master_key_id         = aws_kms_key.main.arn
  redrive_allow_policy      = jsonencode({ redrivePermission = "denyAll" })
}

resource "aws_sqs_queue_policy" "failures" {
  for_each  = aws_sqs_queue.failures
  queue_url = each.value.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      { Sid = "TLSOnly", Effect = "Deny", Principal = "*", Action = "sqs:*", Resource = each.value.arn, Condition = { Bool = { "aws:SecureTransport" = "false" } } }
      ], each.key == "eventbridge" ? [
      { Sid = "RuleDeliveryFailures", Effect = "Allow", Principal = { Service = "events.amazonaws.com" }, Action = "sqs:SendMessage", Resource = each.value.arn, Condition = { ArnEquals = { "aws:SourceArn" = aws_cloudwatch_event_rule.securityhub_remediation.arn }, StringEquals = { "aws:SourceAccount" = local.account_id } } }
    ] : [])
  })
}

resource "aws_iam_role_policy" "lambda_failure_delivery" {
  for_each = local.lambda_failure_roles
  role     = each.value
  name     = "${local.prefix}-async-failure-delivery"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["sqs:SendMessage"], Resource = aws_sqs_queue.failures[each.key].arn },
      { Effect = "Allow", Action = ["kms:GenerateDataKey", "kms:Decrypt"], Resource = aws_kms_key.main.arn }
    ]
  })
}

resource "aws_lambda_function_event_invoke_config" "remediation" {
  function_name                = aws_lambda_function.remediate_findings.function_name
  maximum_retry_attempts       = 2
  maximum_event_age_in_seconds = 3600
}
resource "aws_lambda_function_event_invoke_config" "config" {
  function_name                = aws_lambda_function.config_rule.function_name
  maximum_retry_attempts       = 2
  maximum_event_age_in_seconds = 3600
}

locals {
  failure_metrics = merge({
    for name, queue in aws_sqs_queue.failures : "${name}-queue" => {
      namespace  = "AWS/SQS", metric = "ApproximateNumberOfMessagesVisible", statistic = "Maximum",
      dimensions = { QueueName = queue.name }
    }
    }, {
    for metric in ["Throttles", "AsyncEventsDropped", "DeadLetterErrors"] : "remediation-${lower(metric)}" => {
      namespace  = "AWS/Lambda", metric = metric, statistic = "Sum",
      dimensions = { FunctionName = aws_lambda_function.remediate_findings.function_name }
    }
    }, {
    "config-errors"        = { namespace = "AWS/Lambda", metric = "Errors", statistic = "Sum", dimensions = { FunctionName = aws_lambda_function.config_rule.function_name } }
    "eventbridge-delivery" = { namespace = "AWS/Events", metric = "FailedInvocations", statistic = "Sum", dimensions = { RuleName = aws_cloudwatch_event_rule.securityhub_remediation.name } }
  })
}

resource "aws_cloudwatch_metric_alarm" "async_failures" {
  for_each            = local.failure_metrics
  alarm_name          = "${local.prefix}-${each.key}"
  alarm_description   = "Investigate asynchronous delivery/execution failures; inspect queue before safe replay"
  namespace           = each.value.namespace
  metric_name         = each.value.metric
  dimensions          = each.value.dimensions
  statistic           = each.value.statistic
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}
