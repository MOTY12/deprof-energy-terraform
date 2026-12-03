locals {
  remediable_controls = ["EC2.13", "EC2.14", "S3.8"]
}

# 1. Security Hub failed findings for remediable controls -> remediation Lambda

resource "aws_cloudwatch_event_rule" "securityhub_remediation" {
  name        = "${local.prefix}-securityhub-remediation"
  description = "Failed Security Hub findings that ${local.prefix} remediates automatically"
  event_pattern = jsonencode({
    source        = ["aws.securityhub"]
    "detail-type" = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Compliance  = { Status = ["FAILED"], SecurityControlId = local.remediable_controls }
        RecordState = ["ACTIVE"]
        Workflow    = { Status = ["NEW"] }
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "securityhub_remediation" {
  rule      = aws_cloudwatch_event_rule.securityhub_remediation.name
  target_id = "remediate-findings-lambda"
  arn       = aws_lambda_function.remediate_findings.arn
  dead_letter_config { arn = aws_sqs_queue.failures["eventbridge"].arn }
  retry_policy {
    maximum_event_age_in_seconds = 3600
    maximum_retry_attempts       = 10
  }
  depends_on = [aws_sqs_queue_policy.failures]
}

# 2. High and critical Security Hub findings -> SNS

resource "aws_cloudwatch_event_rule" "securityhub_high" {
  name        = "${local.prefix}-securityhub-high-critical"
  description = "High and critical Security Hub findings"
  event_pattern = jsonencode({
    source        = ["aws.securityhub"]
    "detail-type" = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity    = { Label = ["HIGH", "CRITICAL"] }
        RecordState = ["ACTIVE"]
        Workflow    = { Status = ["NEW"] }
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "securityhub_high" {
  rule      = aws_cloudwatch_event_rule.securityhub_high.name
  target_id = "sns"
  arn       = aws_sns_topic.alerts.arn

  input_transformer {
    input_paths = {
      title    = "$.detail.findings[0].Title"
      severity = "$.detail.findings[0].Severity.Label"
      resource = "$.detail.findings[0].Resources[0].Id"
      account  = "$.detail.findings[0].AwsAccountId"
    }
    input_template = "\"[${upper(local.prefix)}] Security Hub <severity> finding in account <account>: <title>. Resource: <resource>\""
  }
}

# 3. GuardDuty findings with severity 4 or above -> SNS

resource "aws_cloudwatch_event_rule" "guardduty" {
  name        = "${local.prefix}-guardduty-findings"
  description = "Amazon GuardDuty findings of medium severity and above"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", 4] }]
    }
  })
}

resource "aws_cloudwatch_event_target" "guardduty" {
  rule      = aws_cloudwatch_event_rule.guardduty.name
  target_id = "sns"
  arn       = aws_sns_topic.alerts.arn

  input_transformer {
    input_paths = {
      type     = "$.detail.type"
      severity = "$.detail.severity"
      title    = "$.detail.title"
      region   = "$.region"
    }
    input_template = "\"[${upper(local.prefix)}] GuardDuty finding (severity <severity>) in <region>: <type>. <title>\""
  }
}

# 4. Any AWS Config rule turning NON_COMPLIANT -> SNS

resource "aws_cloudwatch_event_rule" "config_noncompliant" {
  name        = "${local.prefix}-config-noncompliant"
  description = "AWS Config rule evaluations that become NON_COMPLIANT"
  event_pattern = jsonencode({
    source        = ["aws.config"]
    "detail-type" = ["Config Rules Compliance Change"]
    detail = {
      configRuleName      = [{ prefix = "${local.prefix}-" }]
      newEvaluationResult = { complianceType = ["NON_COMPLIANT"] }
    }
  })
}

resource "aws_cloudwatch_event_target" "config_noncompliant" {
  rule      = aws_cloudwatch_event_rule.config_noncompliant.name
  target_id = "sns"
  arn       = aws_sns_topic.alerts.arn

  input_transformer {
    input_paths = {
      rule     = "$.detail.configRuleName"
      resource = "$.detail.resourceId"
      type     = "$.detail.resourceType"
    }
    input_template = "\"[${upper(local.prefix)}] AWS Config rule <rule> is NON_COMPLIANT for <type> <resource>.\""
  }
}

# 5. Restricted ports open to the internet -> AWS Systems Manager Automation directly

data "aws_iam_policy_document" "events_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "events_ssm" {
  count              = 1 # Retain the legacy state address; its rule stays disabled.
  name               = "${local.prefix}-events-start-automation"
  assume_role_policy = data.aws_iam_policy_document.events_assume.json
}

resource "aws_iam_role_policy" "events_ssm" {
  count = 1 # Retain the legacy state address; its rule stays disabled.
  name  = "${local.prefix}-events-start-automation"
  role  = aws_iam_role.events_ssm[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["ssm:StartAutomationExecution"]
        Resource = "arn:${local.partition}:ssm:${local.region}:*:automation-definition/AWS-DisablePublicAccessForSecurityGroup:*"
      },
      {
        Effect   = "Allow"
        Action   = ["iam:PassRole"]
        Resource = aws_iam_role.ssm_automation.arn
        Condition = {
          StringEquals = { "iam:PassedToService" = "ssm.amazonaws.com" }
        }
      },
    ]
  })
}

resource "aws_cloudwatch_event_rule" "restricted_ports_automation" {
  count       = 1 # Retain the legacy state address; never enable this competing writer.
  name        = "${local.prefix}-restricted-ports-automation"
  description = "Legacy direct automation retained disabled; Lambda is the sole automatic SG writer"
  state       = "DISABLED"
  event_pattern = jsonencode({
    source        = ["aws.config"]
    "detail-type" = ["Config Rules Compliance Change"]
    detail = {
      configRuleName      = [aws_config_config_rule.managed["restricted-common-ports"].name]
      resourceType        = ["AWS::EC2::SecurityGroup"]
      newEvaluationResult = { complianceType = ["NON_COMPLIANT"] }
    }
  })
}

resource "aws_cloudwatch_event_target" "restricted_ports_automation" {
  count     = 1 # Retain the legacy target address on upgrades.
  rule      = aws_cloudwatch_event_rule.restricted_ports_automation[0].name
  target_id = "ssm-automation"
  arn       = "arn:${local.partition}:ssm:${local.region}:${local.account_id}:automation-definition/AWS-DisablePublicAccessForSecurityGroup:$DEFAULT"
  role_arn  = aws_iam_role.events_ssm[0].arn

  input_transformer {
    input_paths = {
      group = "$.detail.resourceId"
    }
    input_template = "{\"GroupId\":[<group>],\"AutomationAssumeRole\":[\"${aws_iam_role.ssm_automation.arn}\"]}"
  }
}
