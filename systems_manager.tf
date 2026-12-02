# Instance profile for operational EC2 instances (attach to every managed instance)

data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "ec2_ssm" {
  name               = "${local.prefix}-ec2-ssm-managed"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

resource "aws_iam_role_policy_attachment" "ec2_ssm_core" {
  role       = aws_iam_role.ec2_ssm.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy_attachment" "ec2_cloudwatch_agent" {
  role       = aws_iam_role.ec2_ssm.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/CloudWatchAgentServerPolicy"
}

resource "aws_iam_instance_profile" "ec2_ssm" {
  name = "${local.prefix}-ec2-ssm-managed"
  role = aws_iam_role.ec2_ssm.name
}

# Separate patch groups avoid accidental OS/baseline targeting overlap.
locals {
  linux_patch_group   = "${var.patch_group}-amazon-linux-2023"
  windows_patch_group = "${var.patch_group}-windows"
}

# Patch Manager

resource "aws_ssm_patch_baseline" "linux" {
  name             = "${local.prefix}-amazon-linux-2023-baseline"
  description      = "Security and bug fix patches for ${var.customer_name} Amazon Linux 2023 instances"
  operating_system = "AMAZON_LINUX_2023"

  approval_rule {
    approve_after_days  = 7
    compliance_level    = "HIGH"
    enable_non_security = false

    patch_filter {
      key    = "CLASSIFICATION"
      values = ["Security", "Bugfix"]
    }

    patch_filter {
      key    = "SEVERITY"
      values = ["Critical", "Important"]
    }
  }
}

resource "aws_ssm_patch_baseline" "windows" {
  name             = "${local.prefix}-windows-baseline"
  description      = "Critical and security updates for ${var.customer_name} Windows instances"
  operating_system = "WINDOWS"

  approval_rule {
    approve_after_days = 7
    compliance_level   = "HIGH"

    patch_filter {
      key    = "CLASSIFICATION"
      values = ["CriticalUpdates", "SecurityUpdates"]
    }

    patch_filter {
      key    = "MSRC_SEVERITY"
      values = ["Critical", "Important"]
    }
  }
}

resource "aws_ssm_patch_group" "linux" {
  baseline_id = aws_ssm_patch_baseline.linux.id
  patch_group = local.linux_patch_group
}

resource "aws_ssm_patch_group" "windows" {
  baseline_id = aws_ssm_patch_baseline.windows.id
  patch_group = local.windows_patch_group
}

resource "aws_ssm_maintenance_window" "patching" {
  name                       = "${local.prefix}-patch-window"
  schedule                   = var.patch_window_schedule
  duration                   = 3
  cutoff                     = 1
  allow_unassociated_targets = false
}

resource "aws_ssm_maintenance_window_target" "patching" {
  window_id     = aws_ssm_maintenance_window.patching.id
  name          = "${local.prefix}-patch-group"
  resource_type = "INSTANCE"

  targets {
    key    = "tag:PatchGroup"
    values = [local.linux_patch_group, local.windows_patch_group]
  }
}

resource "aws_ssm_maintenance_window_task" "install_patches" {
  window_id       = aws_ssm_maintenance_window.patching.id
  name            = "${local.prefix}-install-patches"
  task_type       = "RUN_COMMAND"
  task_arn        = "AWS-RunPatchBaseline"
  priority        = 1
  max_concurrency = "50%"
  max_errors      = "25%"

  targets {
    key    = "WindowTargetIds"
    values = [aws_ssm_maintenance_window_target.patching.id]
  }

  task_invocation_parameters {
    run_command_parameters {
      timeout_seconds = 3600

      parameter {
        name   = "Operation"
        values = ["Install"]
      }

      parameter {
        name   = "RebootOption"
        values = ["RebootIfNeeded"]
      }
    }
  }
}

# State Manager associations

resource "aws_ssm_association" "patch_scan" {
  name                = "AWS-RunPatchBaseline"
  association_name    = "${local.prefix}-daily-patch-scan"
  schedule_expression = "rate(1 day)"
  compliance_severity = "HIGH"

  parameters = {
    Operation = "Scan"
  }

  targets {
    key    = "tag:PatchGroup"
    values = [local.linux_patch_group, local.windows_patch_group]
  }
}

resource "aws_ssm_association" "update_agent" {
  name                = "AWS-UpdateSSMAgent"
  association_name    = "${local.prefix}-update-ssm-agent"
  schedule_expression = "rate(14 days)"

  targets {
    key    = "tag:PatchGroup"
    values = [local.linux_patch_group, local.windows_patch_group]
  }
}

resource "aws_ssm_association" "inventory" {
  name                = "AWS-GatherSoftwareInventory"
  association_name    = "${local.prefix}-software-inventory"
  schedule_expression = "rate(12 hours)"

  targets {
    key    = "tag:PatchGroup"
    values = [local.linux_patch_group, local.windows_patch_group]
  }
}
