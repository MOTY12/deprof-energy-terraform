# Dedicated, single-AZ validation network. No public subnet, IGW, NAT or default route.
resource "aws_vpc" "deprof" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "${local.prefix}-operations" }
}

resource "aws_subnet" "private" {
  vpc_id                  = aws_vpc.deprof.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, 0)
  map_public_ip_on_launch = false
  tags                    = { Name = "${local.prefix}-private" }
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.deprof.id
  tags   = { Name = "${local.prefix}-private" }
}

resource "aws_route_table_association" "private" {
  subnet_id      = aws_subnet.private.id
  route_table_id = aws_route_table.private.id
}

# Adopt only the default group created inside this new VPC, never an existing VPC.
resource "aws_default_security_group" "deprof" {
  vpc_id = aws_vpc.deprof.id
  tags   = { Name = "${local.prefix}-default-deny" }
}

resource "aws_security_group" "ssm_endpoints" {
  name_prefix = "${local.prefix}-ssm-endpoints-"
  description = "Private SSM and logging endpoints; ingress only from approved managed instances"
  vpc_id      = aws_vpc.deprof.id
}

resource "aws_vpc_security_group_ingress_rule" "ssm_endpoints" {
  count                        = var.enable_ssm_test_instance && !local.use_existing_ssm_subnet ? 1 : 0
  security_group_id            = aws_security_group.ssm_endpoints.id
  referenced_security_group_id = aws_security_group.ssm_test[0].id
  from_port                    = 443
  to_port                      = 443
  ip_protocol                  = "tcp"
  description                  = "TLS from the private test instance only"
}

resource "aws_vpc_security_group_egress_rule" "test_endpoints" {
  count                        = var.enable_ssm_test_instance && !local.use_existing_ssm_subnet ? 1 : 0
  security_group_id            = aws_security_group.ssm_test[0].id
  referenced_security_group_id = aws_security_group.ssm_endpoints.id
  from_port                    = 443
  to_port                      = 443
  ip_protocol                  = "tcp"
  description                  = "TLS to private SSM and CloudWatch Logs endpoints"
}

locals {
  endpoint_services = toset(concat(["ssm", "ssmmessages", "logs"], var.enable_legacy_ec2messages_endpoint ? ["ec2messages"] : []))
  # Exact AWS-managed patch names verified against the AWS regional reference.
  # A Region change requires explicit reviewed names, rather than wildcard buckets.
  patch_bucket_names = var.ssm_patch_bucket_names == null ? toset([
    "patch-baseline-snapshot-eu-west-2", "aws-patch-manager-eu-west-2-902a2bc74"
  ]) : var.ssm_patch_bucket_names
  # Regional AWS-managed SSM artifacts plus the official AL2023 repository.
  package_bucket_arns = concat([
    "arn:${local.partition}:s3:::amazon-ssm-${local.region}",
    "arn:${local.partition}:s3:::aws-ssm-${local.region}",
    "arn:${local.partition}:s3:::aws-windows-downloads-${local.region}",
    "arn:${local.partition}:s3:::${local.region}-birdwatcher-prod",
    "arn:${local.partition}:s3:::al2023-repos-${local.region}-de612dc2",
  ], [for name in sort(tolist(local.patch_bucket_names)) : "arn:${local.partition}:s3:::${name}"], sort(tolist(var.additional_package_bucket_arns)))
}

resource "aws_vpc_endpoint" "ssm" {
  for_each            = local.endpoint_services
  vpc_id              = aws_vpc.deprof.id
  service_name        = "com.amazonaws.${local.region}.${each.key}"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = [aws_subnet.private.id]
  security_group_ids  = [aws_security_group.ssm_endpoints.id]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = each.key == "ssm" ? ["ssm:*"] : each.key == "ssmmessages" ? ["ssmmessages:*"] : each.key == "ec2messages" ? ["ec2messages:*"] : ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
      Resource  = "*"
      Condition = { ArnEquals = { "aws:PrincipalArn" = aws_iam_role.ec2_ssm.arn } }
    }]
  })
  tags = { Name = "${local.prefix}-${each.key}" }
}

# Gateway policy permits only read-only access to approved package/artifact objects.
# Principal=* is intentional: AWS patch documents also use presigned S3 downloads.
resource "aws_vpc_endpoint" "packages" {
  vpc_id            = aws_vpc.deprof.id
  service_name      = "com.amazonaws.${local.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = ["s3:GetObject"]
      Resource  = [for arn in local.package_bucket_arns : "${arn}/*"]
    }]
  })
  tags = { Name = "${local.prefix}-approved-packages" }
}

resource "aws_vpc_security_group_egress_rule" "test_packages" {
  count             = var.enable_ssm_test_instance && !local.use_existing_ssm_subnet ? 1 : 0
  security_group_id = aws_security_group.ssm_test[0].id
  prefix_list_id    = aws_vpc_endpoint.packages.prefix_list_id
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
  description       = "HTTPS to regional S3; endpoint policy restricts package buckets"
}

resource "aws_iam_role_policy" "ec2_packages" {
  name = "${local.prefix}-approved-package-downloads"
  role = aws_iam_role.ec2_ssm.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = [for arn in local.package_bucket_arns : "${arn}/*"] }]
  })
}

resource "aws_cloudwatch_log_group" "vpc_flow" {
  name              = "/aws/vpc/${local.prefix}-flow"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.main.arn
}

resource "aws_iam_role" "vpc_flow" {
  name = "${local.prefix}-vpc-flow"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "vpc-flow-logs.amazonaws.com" }, Condition = { StringEquals = { "aws:SourceAccount" = var.expected_account_id }, ArnLike = { "aws:SourceArn" = "arn:${local.partition}:ec2:${local.region}:${local.account_id}:vpc-flow-log/*" } } }]
  })
}

resource "aws_iam_role_policy" "vpc_flow" {
  role = aws_iam_role.vpc_flow.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"], Resource = "${aws_cloudwatch_log_group.vpc_flow.arn}:*" },
      { Effect = "Allow", Action = ["logs:DescribeLogGroups"], Resource = "*" }
    ]
  })
}

resource "aws_flow_log" "deprof" {
  vpc_id                   = aws_vpc.deprof.id
  traffic_type             = "ALL"
  iam_role_arn             = aws_iam_role.vpc_flow.arn
  log_destination          = aws_cloudwatch_log_group.vpc_flow.arn
  max_aggregation_interval = 60
  depends_on               = [aws_iam_role_policy.vpc_flow]
}
