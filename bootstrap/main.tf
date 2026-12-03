# Separate root module. Keep bootstrap state local/encrypted or in a separate
# pre-existing administrative backend; never depend on the bucket being created.
terraform {
  required_version = ">= 1.11.0"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.80.0, < 7.0.0" }
  }
}
provider "aws" {
  region              = var.region
  allowed_account_ids = [var.expected_account_id]
  default_tags { tags = { Project = "deprof-backend", ManagedBy = "Terraform" } }
}
data "aws_partition" "current" {}
data "aws_caller_identity" "current" {
  lifecycle {
    postcondition {
      condition     = self.account_id == var.expected_account_id
      error_message = "Bootstrap credentials belong to a different AWS account."
    }
  }
}
variable "expected_account_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.expected_account_id))
    error_message = "A 12-digit expected AWS account ID is required."
  }
}
variable "region" {
  type    = string
  default = "eu-west-2"
}
variable "bucket_name" {
  type        = string
  description = "Unique dedicated backend bucket name (up to 48 characters leaves room for the log suffix)."
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,46}[a-z0-9]$", var.bucket_name))
    error_message = "Use a 3–48 character lowercase bucket name with letters, digits and hyphens."
  }
}
variable "state_key" {
  type    = string
  default = "deprof/compliance-monitoring/terraform.tfstate"
}
variable "state_access_role_arns" {
  type        = set(string)
  description = "Exact IAM role ARNs for bootstrap administration and Terraform state access. Include the current bootstrap role."
  validation {
    condition     = length(var.state_access_role_arns) > 0 && alltrue([for arn in var.state_access_role_arns : can(regex("^arn:[a-z-]+:iam::[0-9]{12}:role/.+$", arn)) && !strcontains(arn, "*") && try(split(":", arn)[4], "") == var.expected_account_id])
    error_message = "Provide at least one exact IAM role ARN."
  }
}
locals { partition = data.aws_partition.current.partition }
resource "aws_kms_key" "state" {
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Sid = "AccountAdministration", Effect = "Allow", Principal = { AWS = "arn:${local.partition}:iam::${var.expected_account_id}:root" }, Action = "kms:*", Resource = "*" }]
  })
  description             = "Deprof Terraform state encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  lifecycle { prevent_destroy = true }
}
resource "aws_s3_bucket" "state" {
  bucket        = var.bucket_name
  force_destroy = false
  lifecycle { prevent_destroy = true }
}
resource "aws_s3_bucket_ownership_controls" "state" {
  bucket = aws_s3_bucket.state.id
  rule { object_ownership = "BucketOwnerEnforced" }
}
resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id
  versioning_configuration { status = "Enabled" }
}
resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    bucket_key_enabled = true
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.state.arn
    }
  }
}
resource "aws_s3_bucket_policy" "state" {
  bucket = aws_s3_bucket.state.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "TLSOnly", Effect = "Deny", Principal = "*", Action = "s3:*", Resource = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"], Condition = { Bool = { "aws:SecureTransport" = "false" } } },
      { Sid = "ApprovedRolesOnly", Effect = "Deny", Principal = "*", Action = "s3:*", Resource = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"], Condition = { ArnNotEquals = { "aws:PrincipalArn" = concat(tolist(var.state_access_role_arns), ["arn:${local.partition}:iam::${var.expected_account_id}:root"]) } } }
    ]
  })
}
resource "aws_s3_bucket_lifecycle_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    id     = "abort-incomplete-uploads"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload { days_after_initiation = 7 }
    # Never expire current/noncurrent state versions automatically.
  }
}
locals {
  backend_configuration = {
    bucket              = aws_s3_bucket.state.id
    key                 = var.state_key
    region              = var.region
    encrypt             = true
    kms_key_id          = aws_kms_key.state.arn
    use_lockfile        = true
    allowed_account_ids = [var.expected_account_id]
  }
}
output "backend_configuration" { value = local.backend_configuration }
output "backend_hcl" {
  value = join("\n", [for key, value in local.backend_configuration : "${key} = ${jsonencode(value)}"])
}
# Attach this policy to each approved state-access role through its owning IAM stack.
# The bucket restriction is a boundary, not an Allow grant.
output "state_access_policy" {
  value = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["s3:ListBucket"], Resource = aws_s3_bucket.state.arn, Condition = { StringLike = { "s3:prefix" = [var.state_key, "${var.state_key}.tflock"] } } },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = "${aws_s3_bucket.state.arn}/${var.state_key}" },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], Resource = "${aws_s3_bucket.state.arn}/${var.state_key}.tflock" },
      { Effect = "Allow", Action = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"], Resource = aws_kms_key.state.arn }
    ]
  })
}
