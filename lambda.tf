data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

# Remediation function triggered by Security Hub findings through EventBridge

data "archive_file" "remediate_findings" {
  type        = "zip"
  source_dir  = "${path.module}/lambda/remediate_findings"
  output_path = "${path.module}/build/remediate_findings.zip"
}

resource "aws_cloudwatch_log_group" "remediate_findings" {
  name              = "/aws/lambda/${local.prefix}-remediate-findings"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.main.arn
}

resource "aws_iam_role" "remediate_findings" {
  name               = "${local.prefix}-remediate-findings"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy" "remediate_findings" {
  name = "${local.prefix}-remediate-findings"
  role = aws_iam_role.remediate_findings.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "Logs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.remediate_findings.arn}:*"
      },
      {
        Sid    = "SecurityGroups"
        Effect = "Allow"
        Action = [
          "ec2:DescribeSecurityGroups",
          "ec2:RevokeSecurityGroupIngress",
        ]
        Resource = "*"
      },
      {
        Sid    = "S3PublicAccess"
        Effect = "Allow"
        Action = [
          "s3:GetBucketPublicAccessBlock",
          "s3:PutBucketPublicAccessBlock",
        ]
        Resource = "arn:${local.partition}:s3:::*"
      },
      {
        Sid      = "SecurityHubWorkflow"
        Effect   = "Allow"
        Action   = ["securityhub:BatchUpdateFindings"]
        Resource = "*"
      },
      {
        Sid      = "Notify"
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = aws_sns_topic.alerts.arn
      },
      {
        Sid      = "Kms"
        Effect   = "Allow"
        Action   = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource = aws_kms_key.main.arn
      },
    ]
  })
}

resource "aws_lambda_function" "remediate_findings" {
  function_name    = "${local.prefix}-remediate-findings"
  description      = "Revokes public ingress on restricted ports and blocks public S3 access from Security Hub findings"
  role             = aws_iam_role.remediate_findings.arn
  runtime          = "python3.12"
  handler          = "index.handler"
  filename         = data.archive_file.remediate_findings.output_path
  source_code_hash = data.archive_file.remediate_findings.output_base64sha256
  timeout          = 60
  memory_size      = 256
  kms_key_arn      = aws_kms_key.main.arn

  environment {
    variables = {
      SNS_TOPIC_ARN    = aws_sns_topic.alerts.arn
      RESTRICTED_PORTS = join(",", [for p in var.restricted_ports : tostring(p)])
      AUTO_REMEDIATE   = tostring(var.enable_auto_remediation)
      CUSTOMER_PREFIX  = local.prefix
    }
  }

  depends_on = [aws_cloudwatch_log_group.remediate_findings, aws_iam_role_policy.remediate_findings]
}

resource "aws_lambda_permission" "remediate_findings_events" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediate_findings.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.securityhub_remediation.arn
}

# Custom AWS Config rule evaluator

data "archive_file" "config_rule" {
  type        = "zip"
  source_dir  = "${path.module}/lambda/config_rule_s3_data_protection"
  output_path = "${path.module}/build/config_rule_s3_data_protection.zip"
}

resource "aws_cloudwatch_log_group" "config_rule" {
  name              = "/aws/lambda/${local.prefix}-config-rule-s3-data-protection"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.main.arn
}

resource "aws_iam_role" "config_rule" {
  name               = "${local.prefix}-config-rule-s3-data-protection"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy" "config_rule" {
  name = "${local.prefix}-config-rule-s3-data-protection"
  role = aws_iam_role.config_rule.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.config_rule.arn}:*"
      },
      {
        Effect   = "Allow"
        Action   = ["config:PutEvaluations"]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = ["s3:GetBucketVersioning", "s3:GetBucketTagging"]
        Resource = "arn:${local.partition}:s3:::*"
      },
      {
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = aws_kms_key.main.arn
      },
    ]
  })
}

resource "aws_lambda_function" "config_rule" {
  function_name    = "${local.prefix}-config-rule-s3-data-protection"
  description      = "Custom AWS Config rule: S3 buckets must be versioned and tagged with a data classification"
  role             = aws_iam_role.config_rule.arn
  runtime          = "python3.12"
  handler          = "index.handler"
  filename         = data.archive_file.config_rule.output_path
  source_code_hash = data.archive_file.config_rule.output_base64sha256
  timeout          = 30
  memory_size      = 128
  kms_key_arn      = aws_kms_key.main.arn

  environment {
    variables = {
      REQUIRED_TAG = var.data_classification_tag_key
    }
  }

  depends_on = [aws_cloudwatch_log_group.config_rule, aws_iam_role_policy.config_rule]
}

resource "aws_lambda_permission" "config_rule" {
  statement_id   = "AllowConfigInvoke"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.config_rule.function_name
  principal      = "config.amazonaws.com"
  source_account = local.account_id
}
