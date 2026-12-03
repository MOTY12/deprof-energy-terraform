variable "customer_prefix" {
  description = "Prefix applied to every resource name."
  type        = string
  default     = "deprof"

  validation {
    condition     = can(regex("^[a-z0-9-]{3,20}$", var.customer_prefix))
    error_message = "Use 3 to 20 lowercase letters, digits or hyphens."
  }
}

variable "customer_name" {
  description = "Customer name used in tags and descriptions."
  type        = string
  default     = "Deprof Energy"
}

variable "region" {
  description = "AWS Region for the deployment."
  type        = string
  default     = "eu-west-2"
}

variable "environment" {
  description = "Environment tag value."
  type        = string
  default     = "production"
}

variable "cost_centre" {
  description = "CostCentre tag value."
  type        = string
  default     = "deprof-operations"
}

variable "owner" {
  description = "Owner tag value."
  type        = string
  default     = "Crux Limited"
}

variable "alert_email" {
  description = "Email address that receives compliance and remediation alerts."
  type        = string
}

variable "required_tag_keys" {
  description = "Tag keys every taggable resource must carry (maximum 6)."
  type        = list(string)
  default     = ["Project", "Owner", "Environment", "CostCentre"]

  validation {
    condition     = length(var.required_tag_keys) <= 6
    error_message = "The REQUIRED_TAGS managed rule accepts at most 6 tag keys."
  }
}

variable "data_classification_tag_key" {
  description = "Tag key the custom Config rule expects on every S3 bucket."
  type        = string
  default     = "DataClassification"
}

variable "restricted_ports" {
  description = "Ports that must never be open to 0.0.0.0/0 or ::/0 (maximum 5 for the managed rule)."
  type        = list(number)
  default     = [22, 3389, 3306, 1433, 5432]

  validation {
    condition = length(var.restricted_ports) > 0 && length(var.restricted_ports) <= 5 && alltrue([
      for port in var.restricted_ports : port >= 1 && port <= 65535 && floor(port) == port
    ])
    error_message = "Supply between 1 and 5 valid integer port numbers (1–65535)."
  }
}

variable "authorized_public_tcp_ports" {
  description = "TCP ports allowed to be open to the internet."
  type        = string
  default     = "443"
}

variable "enable_auto_remediation" {
  description = "Opt in to Lambda remediation of explicitly tagged security groups and allowlisted buckets. Config runbooks remain manual."
  type        = bool
  default     = false
}

variable "enable_guardduty_s3_protection" {
  description = "Enable GuardDuty S3 data event monitoring (adds cost)."
  type        = bool
  default     = true
}

variable "enable_cis_standard" {
  description = "Also subscribe Security Hub to the CIS AWS Foundations Benchmark v3.0.0."
  type        = bool
  default     = false
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention in days."
  type        = number
  default     = 365
}

variable "patch_group" {
  description = "Base for separate PatchGroup tag values: <base>-amazon-linux-2023 and <base>-windows."
  type        = string
  default     = "deprof-operations"
}

variable "patch_window_schedule" {
  description = "Maintenance window schedule for patch installation (cron, UTC)."
  type        = string
  default     = "cron(0 1 ? * SUN *)"
}

variable "service_catalog_principal_arns" {
  description = "IAM role or user ARNs allowed to launch products from the Service Catalog portfolio."
  type        = list(string)
  default     = []
}

variable "bedrock_model_ids" {
  description = "Foundation model IDs the agentic AI workload may invoke."
  type        = list(string)
}

variable "agent_trusted_services" {
  description = "AWS service principals allowed to assume the AI agent execution role."
  type        = list(string)
  default     = ["bedrock.amazonaws.com", "lambda.amazonaws.com"]
}

variable "remediation_bucket_names" {
  description = "Explicit bucket allowlist for Lambda public access blocking; empty disables bucket mutations."
  type        = set(string)
  default     = []
}

variable "enable_ssm_test_instance" {
  description = "Create an optional private Amazon Linux 2023 SSM validation instance."
  type        = bool
  default     = false

}

variable "ssm_test_subnet_id" {
  description = "Optional existing private subnet override. Null uses the new dedicated private subnet; overrides require operator-managed connectivity."
  type        = string
  default     = null
}

variable "ssm_test_https_cidrs" {
  description = "Additional HTTPS egress destinations for an existing-subnet override only; new VPC access uses endpoint SGs and S3 prefix lists."
  type        = list(string)
  default     = []
}

variable "expected_account_id" {
  description = "Required deployment account ID; provider rejects credentials for any other account."
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.expected_account_id))
    error_message = "expected_account_id must be a 12-digit AWS account ID."
  }
}

variable "manage_account_security_defaults" {
  description = "Explicitly manage account-wide S3 public access blocking and regional EBS encryption defaults. Existing managed settings must stay opted in or be deliberately detached from state."
  type        = bool
  default     = false
}

variable "enable_bedrock_invocation_logging" {
  description = "Opt in to replacing the account/Region Bedrock invocation logging configuration."
  type        = bool
  default     = false
}

variable "vpc_cidr" {
  type        = string
  description = "Dedicated deployment VPC IPv4 CIDR; check for overlap before connecting other networks."
  default     = "10.84.0.0/16"
  validation {
    condition     = can(cidrnetmask(var.vpc_cidr)) && try(tonumber(split("/", var.vpc_cidr)[1]) >= 16 && tonumber(split("/", var.vpc_cidr)[1]) <= 20, false)
    error_message = "Supply an IPv4 VPC CIDR from /16 through /20; the derived private subnet adds 8 prefix bits."
  }
}

variable "enable_legacy_ec2messages_endpoint" {
  type        = bool
  description = "Add ec2messages only for older SSM agents in Regions that support it. Current AL2023 uses ssmmessages."
  default     = false
}

variable "additional_package_bucket_arns" {
  description = "Additional explicitly approved S3 bucket ARNs (no object suffix) for packages. No general internet egress is provisioned."
  type        = set(string)
  default     = []
  validation {
    condition     = alltrue([for arn in var.additional_package_bucket_arns : can(regex("^arn:[a-z-]+:s3:::[a-z0-9.-]+$", arn))])
    error_message = "Use exact S3 bucket ARNs, without wildcards or object suffixes."
  }
}

variable "budgets" {
  description = "Optional monthly USD budgets; empty disables budgets. No tag filters means whole-account spend. Activate cost allocation tags before using filters."
  type = map(object({
    monthly_limit_usd = number
    email_addresses   = set(string)
    actual_percent    = optional(number, 80)
    forecast_percent  = optional(number, 100)
    cost_filters      = optional(map(list(string)), {})
  }))
  default = {}
  validation {
    condition     = alltrue([for b in values(var.budgets) : b.monthly_limit_usd > 0 && length(b.email_addresses) > 0 && length(b.email_addresses) <= 10 && b.actual_percent > 0 && b.forecast_percent > 0])
    error_message = "Each budget needs a positive amount/thresholds and 1–10 email recipients."
  }
}

variable "ssm_patch_bucket_names" {
  description = "Exact approved AWS patch snapshot/document bucket names. Null selects the documented eu-west-2 pair; other Regions must supply their own verified pair."
  type        = set(string)
  default     = null
  validation {
    condition = var.ssm_patch_bucket_names == null ? var.region == "eu-west-2" : (
      length(var.ssm_patch_bucket_names) >= 2 && alltrue([for name in var.ssm_patch_bucket_names : can(regex("^[a-z0-9][a-z0-9.-]+$", name))])
    )
    error_message = "Outside eu-west-2, provide at least two exact approved patch bucket names from the AWS regional reference."
  }
}
