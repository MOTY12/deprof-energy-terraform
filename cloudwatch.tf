# CloudTrail metric filters: who changed security groups, IAM policies or S3 bucket settings

locals {
  change_alarms = {
    "security-group-changes" = {
      description = "A security group was created, changed or deleted"
      pattern     = "{ ($.eventName = AuthorizeSecurityGroupIngress) || ($.eventName = AuthorizeSecurityGroupEgress) || ($.eventName = RevokeSecurityGroupIngress) || ($.eventName = RevokeSecurityGroupEgress) || ($.eventName = CreateSecurityGroup) || ($.eventName = DeleteSecurityGroup) }"
    }
    "iam-policy-changes" = {
      description = "An IAM policy was created, changed, attached or detached"
      pattern     = "{ ($.eventName = DeleteGroupPolicy) || ($.eventName = DeleteRolePolicy) || ($.eventName = DeleteUserPolicy) || ($.eventName = PutGroupPolicy) || ($.eventName = PutRolePolicy) || ($.eventName = PutUserPolicy) || ($.eventName = CreatePolicy) || ($.eventName = DeletePolicy) || ($.eventName = CreatePolicyVersion) || ($.eventName = DeletePolicyVersion) || ($.eventName = AttachRolePolicy) || ($.eventName = DetachRolePolicy) || ($.eventName = AttachUserPolicy) || ($.eventName = DetachUserPolicy) || ($.eventName = AttachGroupPolicy) || ($.eventName = DetachGroupPolicy) }"
    }
    "s3-bucket-policy-changes" = {
      description = "An S3 bucket policy, ACL or public access setting was changed"
      pattern     = "{ ($.eventSource = s3.amazonaws.com) && (($.eventName = PutBucketAcl) || ($.eventName = PutBucketPolicy) || ($.eventName = DeleteBucketPolicy) || ($.eventName = PutBucketPublicAccessBlock) || ($.eventName = DeleteBucketPublicAccessBlock) || ($.eventName = DeleteBucketEncryption)) }"
    }
    "root-account-usage" = {
      description = "The root user was used"
      pattern     = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"
    }
  }
}

resource "aws_cloudwatch_log_metric_filter" "changes" {
  for_each       = local.change_alarms
  name           = "${local.prefix}-${each.key}"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = each.value.pattern

  metric_transformation {
    name      = each.key
    namespace = "${local.prefix}/GovernanceEvents"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "changes" {
  for_each            = local.change_alarms
  alarm_name          = "${local.prefix}-${each.key}"
  alarm_description   = each.value.description
  namespace           = "${local.prefix}/GovernanceEvents"
  metric_name         = each.key
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]

  depends_on = [aws_cloudwatch_log_metric_filter.changes]
}

resource "aws_cloudwatch_metric_alarm" "remediation_errors" {
  alarm_name          = "${local.prefix}-remediation-lambda-errors"
  alarm_description   = "The remediation function failed"
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.remediate_findings.function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_dashboard" "compliance" {
  dashboard_name = "${local.prefix}-compliance"
  dashboard_body = jsonencode({
    widgets = [
      {
        type   = "metric"
        x      = 0
        y      = 0
        width  = 12
        height = 6
        properties = {
          title  = "Automated remediations"
          region = local.region
          stat   = "Sum"
          period = 3600
          metrics = [
            ["AWS/Lambda", "Invocations", "FunctionName", aws_lambda_function.remediate_findings.function_name],
            ["AWS/Lambda", "Errors", "FunctionName", aws_lambda_function.remediate_findings.function_name],
          ]
        }
      },
      {
        type   = "metric"
        x      = 12
        y      = 0
        width  = 12
        height = 6
        properties = {
          title  = "Governance change events"
          region = local.region
          stat   = "Sum"
          period = 3600
          metrics = [
            for name in keys(local.change_alarms) : ["${local.prefix}/GovernanceEvents", name]
          ]
        }
      },
      {
        type   = "metric"
        x      = 0
        y      = 6
        width  = 12
        height = 6
        properties = {
          title  = "Custom Config rule evaluations"
          region = local.region
          stat   = "Sum"
          period = 3600
          metrics = [
            ["AWS/Lambda", "Invocations", "FunctionName", aws_lambda_function.config_rule.function_name],
            ["AWS/Lambda", "Errors", "FunctionName", aws_lambda_function.config_rule.function_name],
          ]
        }
      },
      {
        type   = "log"
        x      = 12
        y      = 6
        width  = 12
        height = 6
        properties = {
          title  = "Latest remediation actions"
          region = local.region
          query  = "SOURCE '${aws_cloudwatch_log_group.remediate_findings.name}' | fields @timestamp, @message | filter @message like /revoked|enabled|notify only/ | sort @timestamp desc | limit 20"
        }
      },
    ]
  })
}
