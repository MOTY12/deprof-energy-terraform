resource "aws_s3_object" "compliant_bucket_template" {
  bucket       = aws_s3_bucket.this["service_catalog"].id
  key          = "products/compliant-s3-bucket.yaml"
  source       = "${path.module}/templates/compliant-s3-bucket.yaml"
  etag         = filemd5("${path.module}/templates/compliant-s3-bucket.yaml")
  content_type = "application/x-yaml"
}

resource "aws_servicecatalog_portfolio" "approved" {
  name          = "${local.prefix}-approved-products"
  description   = "Pre approved, compliant AWS resources for ${var.customer_name}"
  provider_name = var.owner
}

resource "aws_servicecatalog_product" "compliant_bucket" {
  name        = "${local.prefix}-compliant-s3-bucket"
  owner       = var.owner
  description = "Private, encrypted, versioned S3 bucket with the required tags"
  type        = "CLOUD_FORMATION_TEMPLATE"

  provisioning_artifact_parameters {
    name                        = "v1.0"
    description                 = "Initial version"
    type                        = "CLOUD_FORMATION_TEMPLATE"
    template_url                = "https://${aws_s3_bucket.this["service_catalog"].bucket_regional_domain_name}/${aws_s3_object.compliant_bucket_template.key}"
    disable_template_validation = false
  }
}

resource "aws_servicecatalog_product_portfolio_association" "compliant_bucket" {
  portfolio_id = aws_servicecatalog_portfolio.approved.id
  product_id   = aws_servicecatalog_product.compliant_bucket.id
}

# Launch role: users provision through Service Catalog without holding S3 admin rights

data "aws_iam_policy_document" "servicecatalog_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["servicecatalog.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "servicecatalog_launch" {
  name               = "${local.prefix}-servicecatalog-launch"
  assume_role_policy = data.aws_iam_policy_document.servicecatalog_assume.json
}

resource "aws_iam_role_policy" "servicecatalog_launch" {
  name = "${local.prefix}-servicecatalog-launch"
  role = aws_iam_role.servicecatalog_launch.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "cloudformation:CreateStack",
          "cloudformation:DeleteStack",
          "cloudformation:DescribeStackEvents",
          "cloudformation:DescribeStacks",
          "cloudformation:SetStackPolicy",
          "cloudformation:UpdateStack",
        ]
        Resource = "arn:${local.partition}:cloudformation:${local.region}:${local.account_id}:stack/SC-*/*"
      },
      {
        Effect   = "Allow"
        Action   = ["cloudformation:GetTemplateSummary", "cloudformation:ValidateTemplate"]
        Resource = "*" # ValidateTemplate and pre-stack template inspection need wildcard access.
      },
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = "${aws_s3_bucket.this["service_catalog"].arn}/*"
      },
      {
        Effect = "Allow"
        Action = [
          "s3:CreateBucket",
          "s3:DeleteBucket",
          "s3:PutBucketTagging",
          "s3:PutBucketVersioning",
          "s3:PutEncryptionConfiguration",
          "s3:PutBucketPublicAccessBlock",
          "s3:PutBucketOwnershipControls",
          "s3:PutBucketPolicy",
          "s3:DeleteBucketPolicy",
          "s3:GetBucketPolicy",
          "s3:GetBucketVersioning",
          "s3:GetEncryptionConfiguration",
          "s3:GetBucketPublicAccessBlock",
          "s3:GetBucketOwnershipControls",
          "s3:GetLifecycleConfiguration",
          "s3:GetBucketTagging",
          "s3:GetBucketLocation",
          "s3:PutLifecycleConfiguration",
        ]
        Resource = "arn:${local.partition}:s3:::${local.prefix}-*"
      },
    ]
  })
}

resource "aws_servicecatalog_constraint" "launch_role" {
  portfolio_id = aws_servicecatalog_portfolio.approved.id
  product_id   = aws_servicecatalog_product.compliant_bucket.id
  type         = "LAUNCH"
  description  = "Provision with the ${local.prefix} launch role"
  parameters   = jsonencode({ RoleArn = aws_iam_role.servicecatalog_launch.arn })

  depends_on = [aws_servicecatalog_product_portfolio_association.compliant_bucket]
}

resource "aws_servicecatalog_principal_portfolio_association" "users" {
  for_each      = toset(var.service_catalog_principal_arns)
  portfolio_id  = aws_servicecatalog_portfolio.approved.id
  principal_arn = each.value
}
