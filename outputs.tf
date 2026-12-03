output "alerts_topic_arn" {
  description = "SNS topic for compliance and remediation alerts (confirm the email subscription)"
  value       = aws_sns_topic.alerts.arn
}

output "kms_key_arn" {
  value = aws_kms_key.main.arn
}

output "cloudtrail_arn" {
  value = aws_cloudtrail.main.arn
}

output "log_buckets" {
  value = { for k, b in aws_s3_bucket.this : k => b.bucket }
}

output "config_rule_names" {
  value = concat(
    [for r in aws_config_config_rule.managed : r.name],
    [aws_config_config_rule.s3_data_protection.name],
  )
}

output "remediation_lambda" {
  value = aws_lambda_function.remediate_findings.function_name
}

output "ec2_instance_profile" {
  description = "Attach to approved instances and use the OS-specific PatchGroup output"
  value       = aws_iam_instance_profile.ec2_ssm.name
}

output "service_catalog_portfolio_id" {
  value = aws_servicecatalog_portfolio.approved.id
}

output "bedrock_guardrail" {
  value = {
    id      = aws_bedrock_guardrail.agent.guardrail_id
    arn     = aws_bedrock_guardrail.agent.guardrail_arn
    version = aws_bedrock_guardrail_version.agent.version
  }
}

output "ai_agent_role_arn" {
  value = aws_iam_role.agent.arn
}

output "dashboard_url" {
  value = "https://${local.region}.console.aws.amazon.com/cloudwatch/home?region=${local.region}#dashboards:name=${aws_cloudwatch_dashboard.compliance.dashboard_name}"
}

output "patch_groups" {
  value = { amazon_linux_2023 = local.linux_patch_group, windows = local.windows_patch_group }
}

output "ssm_test_instance_id" {
  value = try(aws_instance.ssm_test[0].id, null)
}

output "region" {
  value = var.region
}

output "deployment_network" {
  value = { vpc_id = aws_vpc.deprof.id, private_subnet_id = aws_subnet.private.id, private_route_table_id = aws_route_table.private.id }
}
output "failure_queues" {
  value = { for name, queue in aws_sqs_queue.failures : name => queue.arn }
}
output "budget_names" {
  value = [for budget in aws_budgets_budget.monthly : budget.name]
}
