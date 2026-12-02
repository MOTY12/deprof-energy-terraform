# Role assumed by AWS Systems Manager Automation for every remediation runbook

data "aws_iam_policy_document" "ssm_automation_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ssm.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "ssm_automation" {
  name               = "${local.prefix}-remediation-automation"
  assume_role_policy = data.aws_iam_policy_document.ssm_automation_assume.json
}

resource "aws_iam_role_policy" "ssm_automation" {
  name = "${local.prefix}-remediation-actions"
  role = aws_iam_role.ssm_automation.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "SecurityGroupRemediation"
        Effect = "Allow"
        Action = [
          "ec2:DescribeSecurityGroups",
          "ec2:DescribeSecurityGroupRules",
        ]
        Resource = "*"
      },
      {
        Sid       = "OptedInSecurityGroupMutation"
        Effect    = "Allow"
        Action    = ["ec2:RevokeSecurityGroupIngress"]
        Resource  = "arn:${local.partition}:ec2:${local.region}:${local.account_id}:security-group/*"
        Condition = { StringEquals = { "ec2:ResourceTag/DeprofRemediation" = "true" } }
      },
      {
        Sid    = "S3Remediation"
        Effect = "Allow"
        Action = [
          "s3:GetBucketPublicAccessBlock",
          "s3:PutBucketPublicAccessBlock",
          "s3:GetEncryptionConfiguration",
          "s3:PutEncryptionConfiguration",
        ]
        Resource = length(var.remediation_bucket_names) > 0 ? [for name in var.remediation_bucket_names : "arn:${local.partition}:s3:::${name}"] : ["arn:${local.partition}:s3:::${local.prefix}-remediation-disabled-${local.account_id}"]
      },
      {
        Sid    = "AccountLevelRemediation"
        Effect = "Allow"
        Action = [
          "iam:GetAccountPasswordPolicy",
          "iam:UpdateAccountPasswordPolicy",
          "ec2:EnableEbsEncryptionByDefault",
          "ec2:GetEbsEncryptionByDefault",
        ]
        Resource = "*"
      },
    ]
  })
}

# AWS Config remediation: AWS Systems Manager Automation documents

locals {
  remediation_attempts = 3
  remediation_retry    = 60
}

resource "aws_config_remediation_configuration" "restricted_ssh" {
  config_rule_name           = aws_config_config_rule.managed["restricted-ssh"].name
  target_type                = "SSM_DOCUMENT"
  target_id                  = "AWS-DisablePublicAccessForSecurityGroup"
  automatic                  = false # Manual only: Lambda owns automatic SG/S3 public-access changes.
  maximum_automatic_attempts = local.remediation_attempts
  retry_attempt_seconds      = local.remediation_retry

  parameter {
    name         = "AutomationAssumeRole"
    static_value = aws_iam_role.ssm_automation.arn
  }

  parameter {
    name           = "GroupId"
    resource_value = "RESOURCE_ID"
  }
}

resource "aws_config_remediation_configuration" "s3_public_read" {
  config_rule_name           = aws_config_config_rule.managed["s3-bucket-public-read-prohibited"].name
  target_type                = "SSM_DOCUMENT"
  target_id                  = "AWSConfigRemediation-ConfigureS3BucketPublicAccessBlock"
  automatic                  = false # Manual only: Lambda owns automatic SG/S3 public-access changes.
  maximum_automatic_attempts = local.remediation_attempts
  retry_attempt_seconds      = local.remediation_retry

  parameter {
    name         = "AutomationAssumeRole"
    static_value = aws_iam_role.ssm_automation.arn
  }

  parameter {
    name           = "BucketName"
    resource_value = "RESOURCE_ID"
  }
}

resource "aws_config_remediation_configuration" "s3_public_write" {
  config_rule_name           = aws_config_config_rule.managed["s3-bucket-public-write-prohibited"].name
  target_type                = "SSM_DOCUMENT"
  target_id                  = "AWSConfigRemediation-ConfigureS3BucketPublicAccessBlock"
  automatic                  = false # Manual only: Lambda owns automatic SG/S3 public-access changes.
  maximum_automatic_attempts = local.remediation_attempts
  retry_attempt_seconds      = local.remediation_retry

  parameter {
    name         = "AutomationAssumeRole"
    static_value = aws_iam_role.ssm_automation.arn
  }

  parameter {
    name           = "BucketName"
    resource_value = "RESOURCE_ID"
  }
}

resource "aws_config_remediation_configuration" "s3_encryption" {
  config_rule_name           = aws_config_config_rule.managed["s3-bucket-server-side-encryption-enabled"].name
  target_type                = "SSM_DOCUMENT"
  target_id                  = "AWS-EnableS3BucketEncryption"
  automatic                  = false # Manual only: Lambda owns automatic SG/S3 public-access changes.
  maximum_automatic_attempts = local.remediation_attempts
  retry_attempt_seconds      = local.remediation_retry

  parameter {
    name         = "AutomationAssumeRole"
    static_value = aws_iam_role.ssm_automation.arn
  }

  parameter {
    name           = "BucketName"
    resource_value = "RESOURCE_ID"
  }

  parameter {
    name         = "SSEAlgorithm"
    static_value = "AES256"
  }
}

resource "aws_config_remediation_configuration" "iam_password_policy" {
  config_rule_name           = aws_config_config_rule.managed["iam-password-policy"].name
  target_type                = "SSM_DOCUMENT"
  target_id                  = "AWSConfigRemediation-SetIAMPasswordPolicy"
  automatic                  = false # Manual only: Lambda owns automatic SG/S3 public-access changes.
  maximum_automatic_attempts = local.remediation_attempts
  retry_attempt_seconds      = local.remediation_retry

  parameter {
    name         = "AutomationAssumeRole"
    static_value = aws_iam_role.ssm_automation.arn
  }
}

resource "aws_config_remediation_configuration" "ebs_encryption_default" {
  config_rule_name           = aws_config_config_rule.managed["ec2-ebs-encryption-by-default"].name
  target_type                = "SSM_DOCUMENT"
  target_id                  = "AWSConfigRemediation-EnableEbsEncryptionByDefault"
  automatic                  = false # Manual only: Lambda owns automatic SG/S3 public-access changes.
  maximum_automatic_attempts = local.remediation_attempts
  retry_attempt_seconds      = local.remediation_retry

  parameter {
    name         = "AutomationAssumeRole"
    static_value = aws_iam_role.ssm_automation.arn
  }
}
