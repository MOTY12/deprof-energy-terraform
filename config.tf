data "aws_iam_policy_document" "config_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "config" {
  name               = "${local.prefix}-config-recorder"
  assume_role_policy = data.aws_iam_policy_document.config_assume.json
}

resource "aws_iam_role_policy_attachment" "config_managed" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_iam_role_policy" "config_delivery" {
  name = "${local.prefix}-config-delivery"
  role = aws_iam_role.config.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource = aws_kms_key.main.arn
      },
      {
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = "${aws_s3_bucket.this["config"].arn}/AWSLogs/${local.account_id}/Config/*"
        Condition = {
          StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" }
        }
      },
      {
        Effect   = "Allow"
        Action   = ["s3:GetBucketAcl", "s3:ListBucket"]
        Resource = aws_s3_bucket.this["config"].arn
      }
    ]
  })
}

resource "aws_config_configuration_recorder" "main" {
  name     = "${local.prefix}-config-recorder"
  role_arn = aws_iam_role.config.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "main" {
  name           = "${local.prefix}-config-delivery"
  s3_bucket_name = aws_s3_bucket.this["config"].id
  s3_kms_key_arn = aws_kms_key.main.arn

  snapshot_delivery_properties {
    delivery_frequency = "TwentyFour_Hours"
  }

  depends_on = [aws_config_configuration_recorder.main, aws_s3_bucket_policy.config]
}

resource "aws_config_configuration_recorder_status" "main" {
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.main]
}

# AWS managed rules

locals {
  restricted_port_params = {
    for idx, port in slice(var.restricted_ports, 0, min(length(var.restricted_ports), 5)) :
    "blockedPort${idx + 1}" => tostring(port)
  }

  required_tag_params = {
    for idx, key in var.required_tag_keys : "tag${idx + 1}Key" => key
  }

  managed_rules = {
    "s3-bucket-public-read-prohibited" = {
      identifier = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
      params     = null
      periodic   = false
      scope      = ["AWS::S3::Bucket"]
    }
    "s3-bucket-public-write-prohibited" = {
      identifier = "S3_BUCKET_PUBLIC_WRITE_PROHIBITED"
      params     = null
      periodic   = false
      scope      = ["AWS::S3::Bucket"]
    }
    "s3-bucket-server-side-encryption-enabled" = {
      identifier = "S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED"
      params     = null
      periodic   = false
      scope      = ["AWS::S3::Bucket"]
    }
    "s3-bucket-ssl-requests-only" = {
      identifier = "S3_BUCKET_SSL_REQUESTS_ONLY"
      params     = null
      periodic   = false
      scope      = ["AWS::S3::Bucket"]
    }
    "encrypted-volumes" = {
      identifier = "ENCRYPTED_VOLUMES"
      params     = null
      periodic   = false
      scope      = ["AWS::EC2::Volume"]
    }
    "ec2-ebs-encryption-by-default" = {
      identifier = "EC2_EBS_ENCRYPTION_BY_DEFAULT"
      params     = null
      periodic   = true
      scope      = null
    }
    "restricted-ssh" = {
      identifier = "INCOMING_SSH_DISABLED"
      params     = null
      periodic   = false
      scope      = ["AWS::EC2::SecurityGroup"]
    }
    "restricted-common-ports" = {
      identifier = "RESTRICTED_INCOMING_TRAFFIC"
      params     = local.restricted_port_params
      periodic   = false
      scope      = ["AWS::EC2::SecurityGroup"]
    }
    "vpc-sg-open-only-to-authorized-ports" = {
      identifier = "VPC_SG_OPEN_ONLY_TO_AUTHORIZED_PORTS"
      params     = { authorizedTcpPorts = var.authorized_public_tcp_ports }
      periodic   = false
      scope      = ["AWS::EC2::SecurityGroup"]
    }
    "iam-password-policy" = {
      identifier = "IAM_PASSWORD_POLICY"
      params = {
        RequireUppercaseCharacters = "true"
        RequireLowercaseCharacters = "true"
        RequireSymbols             = "true"
        RequireNumbers             = "true"
        MinimumPasswordLength      = "14"
        PasswordReusePrevention    = "24"
        MaxPasswordAge             = "90"
      }
      periodic = true
      scope    = null
    }
    "root-account-mfa-enabled" = {
      identifier = "ROOT_ACCOUNT_MFA_ENABLED"
      params     = null
      periodic   = true
      scope      = null
    }
    "cloudtrail-enabled" = {
      identifier = "CLOUD_TRAIL_ENABLED"
      params     = null
      periodic   = true
      scope      = null
    }
    "required-tags" = {
      identifier = "REQUIRED_TAGS"
      params     = local.required_tag_params
      periodic   = false
      scope = [
        "AWS::EC2::Instance",
        "AWS::EC2::Volume",
        "AWS::EC2::SecurityGroup",
        "AWS::S3::Bucket",
        "AWS::RDS::DBInstance",
        "AWS::Lambda::Function",
      ]
    }
    "ec2-instance-managed-by-systems-manager" = {
      identifier = "EC2_INSTANCE_MANAGED_BY_SSM"
      params     = null
      periodic   = false
      scope      = ["AWS::EC2::Instance", "AWS::SSM::ManagedInstanceInventory"]
    }
    "ec2-managedinstance-patch-compliance-status-check" = {
      identifier = "EC2_MANAGEDINSTANCE_PATCH_COMPLIANCE_STATUS_CHECK"
      params     = null
      periodic   = false
      scope      = ["AWS::SSM::PatchCompliance"]
    }
  }
}

resource "aws_config_config_rule" "managed" {
  for_each = local.managed_rules

  name                        = "${local.prefix}-${each.key}"
  input_parameters            = each.value.params == null ? null : jsonencode(each.value.params)
  maximum_execution_frequency = each.value.periodic ? "TwentyFour_Hours" : null

  source {
    owner             = "AWS"
    source_identifier = each.value.identifier
  }

  dynamic "scope" {
    for_each = each.value.scope == null ? [] : [each.value.scope]
    content {
      compliance_resource_types = scope.value
    }
  }

  depends_on = [aws_config_configuration_recorder_status.main]
}

# Custom rule: S3 buckets must be versioned and carry a data classification tag

resource "aws_config_config_rule" "s3_data_protection" {
  name        = "${local.prefix}-s3-data-protection"
  description = "Checks that every S3 bucket has versioning enabled and a ${var.data_classification_tag_key} tag."

  source {
    owner             = "CUSTOM_LAMBDA"
    source_identifier = aws_lambda_function.config_rule.arn

    source_detail {
      message_type = "ConfigurationItemChangeNotification"
    }

    source_detail {
      message_type = "OversizedConfigurationItemChangeNotification"
    }
  }

  scope {
    compliance_resource_types = ["AWS::S3::Bucket"]
  }

  depends_on = [
    aws_config_configuration_recorder_status.main,
    aws_lambda_permission.config_rule,
  ]
}
