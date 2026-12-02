locals {
  prefix     = var.customer_prefix
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = var.region

  common_tags = {
    Customer    = var.customer_name
    Project     = "${var.customer_prefix}-compliance-monitoring"
    Environment = var.environment
    Owner       = var.owner
    CostCentre  = var.cost_centre
    ManagedBy   = "Terraform"
  }

  trail_name = "${local.prefix}-management-trail"
  trail_arn  = "arn:${local.partition}:cloudtrail:${local.region}:${local.account_id}:trail/${local.trail_name}"
}
