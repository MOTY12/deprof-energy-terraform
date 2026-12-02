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
}

variable "authorized_public_tcp_ports" {
  description = "TCP ports allowed to be open to the internet."
  type        = string
  default     = "443"
}

variable "enable_auto_remediation" {
  description = "When true, findings are fixed automatically. When false, they are only reported."
  type        = bool
  default     = true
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
  description = "Value of the Patch Group tag on EC2 instances managed by Patch Manager."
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
