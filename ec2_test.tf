# Reuse an existing private network; this module creates no VPC or public access.
data "aws_subnet" "ssm_test" {
  count = var.enable_ssm_test_instance ? 1 : 0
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
  vpc_id      = data.aws_subnet.ssm_test[0].vpc_id

  egress {
    description = "HTTPS to approved SSM endpoints and package repositories"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.ssm_test_https_cidrs
  }

  lifecycle {
    precondition {
      condition     = var.ssm_test_subnet_id != null && length(var.ssm_test_https_cidrs) > 0
      error_message = "The SSM test requires an explicit private subnet and HTTPS destination CIDRs."
    }
  }
}

resource "aws_instance" "ssm_test" {
  count                       = var.enable_ssm_test_instance ? 1 : 0
  ami                         = data.aws_ssm_parameter.ssm_test_ami[0].value
  instance_type               = "t3.micro"
  subnet_id                   = var.ssm_test_subnet_id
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

  depends_on = [aws_iam_role_policy_attachment.ec2_ssm_core]
}
