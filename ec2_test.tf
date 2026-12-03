# Null subnet input selects the dedicated private subnet. Existing subnet overrides are preserved.
locals {
  use_existing_ssm_subnet = var.ssm_test_subnet_id != null
  ssm_subnet_id           = local.use_existing_ssm_subnet ? var.ssm_test_subnet_id : aws_subnet.private.id
  ssm_vpc_id              = local.use_existing_ssm_subnet && var.enable_ssm_test_instance ? data.aws_subnet.ssm_test[0].vpc_id : aws_vpc.deprof.id
}
data "aws_subnet" "ssm_test" {
  count = var.enable_ssm_test_instance && local.use_existing_ssm_subnet ? 1 : 0
  id    = var.ssm_test_subnet_id
}

data "aws_ssm_parameter" "ssm_test_ami" {
  count = var.enable_ssm_test_instance ? 1 : 0
  name  = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_security_group" "ssm_test" {
  count       = var.enable_ssm_test_instance ? 1 : 0
  name_prefix = "${local.prefix}-ssm-test-"
  description = "SSM test: no ingress, explicit HTTPS egress only"
  vpc_id      = local.ssm_vpc_id

  dynamic "egress" {
    for_each = local.use_existing_ssm_subnet ? [1] : []
    content {
      description = "HTTPS to approved SSM endpoints and package repositories"
      from_port   = 443
      to_port     = 443
      protocol    = "tcp"
      cidr_blocks = var.ssm_test_https_cidrs
    }
  }

  lifecycle {
    precondition {
      condition     = !local.use_existing_ssm_subnet || length(var.ssm_test_https_cidrs) > 0
      error_message = "The SSM test requires an explicit private subnet and HTTPS destination CIDRs."
    }
  }
}

resource "aws_instance" "ssm_test" {
  count                       = var.enable_ssm_test_instance ? 1 : 0
  ami                         = data.aws_ssm_parameter.ssm_test_ami[0].value
  instance_type               = "t3.micro"
  subnet_id                   = local.ssm_subnet_id
  associate_public_ip_address = false
  vpc_security_group_ids      = [aws_security_group.ssm_test[0].id]
  iam_instance_profile        = aws_iam_instance_profile.ec2_ssm.name
  monitoring                  = true
  ebs_optimized               = true

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted             = true
    kms_key_id            = aws_kms_key.main.arn
    volume_type           = "gp3"
    volume_size           = 8
    delete_on_termination = true
  }

  tags = {
    Name       = "${local.prefix}-ssm-test"
    PatchGroup = local.linux_patch_group
  }

  depends_on = [aws_iam_role_policy_attachment.ec2_ssm_core, aws_vpc_endpoint.ssm, aws_vpc_endpoint.packages, aws_iam_role_policy.ec2_packages]
}
