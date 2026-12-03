# Mock providers permit a full graph plan without AWS credentials or API calls.
mock_provider "aws" {
  mock_data "aws_ssm_parameter" {
    defaults = { value = "ami-0123456789abcdef0" }
  }
  mock_data "aws_subnet" {
    defaults = { vpc_id = "vpc-0123456789abcdef0" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
  mock_resource "aws_vpc" {
    override_during = plan
    defaults        = { id = "vpc-0123456789abcdef0" }
  }
  mock_resource "aws_subnet" {
    override_during = plan
    defaults        = { id = "subnet-0abcdef0123456789" }
  }
  mock_resource "aws_security_group" {
    override_during = plan
    defaults        = { id = "sg-0123456789abcdef0" }
  }
  mock_resource "aws_vpc_endpoint" {
    override_during = plan
    defaults        = { prefix_list_id = "pl-0123456789abcdef0" }
  }
  mock_resource "aws_sqs_queue" {
    override_during = plan
    defaults        = { arn = "arn:aws:sqs:eu-west-2:123456789012:test", id = "https://sqs.eu-west-2.amazonaws.com/123456789012/test" }
  }
  mock_resource "aws_cloudwatch_event_rule" {
    override_during = plan
    defaults        = { arn = "arn:aws:events:eu-west-2:123456789012:rule/test" }
  }
  mock_resource "aws_kms_key" {
    override_during = plan
    defaults        = { arn = "arn:aws:kms:eu-west-2:123456789012:key/00000000-0000-0000-0000-000000000000" }
  }
  mock_resource "aws_iam_role" {
    override_during = plan
    defaults        = { arn = "arn:aws:iam::123456789012:role/test" }
  }
  mock_resource "aws_sns_topic" {
    override_during = plan
    defaults        = { arn = "arn:aws:sns:eu-west-2:123456789012:test" }
  }
  mock_resource "aws_lambda_function" {
    override_during = plan
    defaults        = { arn = "arn:aws:lambda:eu-west-2:123456789012:function:test" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    override_during = plan
    defaults        = { arn = "arn:aws:logs:eu-west-2:123456789012:log-group:test" }
  }
  mock_resource "aws_bedrock_guardrail" {
    override_during = plan
    defaults        = { guardrail_arn = "arn:aws:bedrock:eu-west-2:123456789012:guardrail/test" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws", dns_suffix = "amazonaws.com" }
  }
}
# Use the real local archive provider to exercise fresh-clone packaging.
variables {
  expected_account_id = "123456789012"
  alert_email         = "validation@example.com"
  bedrock_model_ids   = ["amazon.titan-text-express-v1"]
}

run "safe_defaults" {
  command = plan
  assert {
    condition     = aws_lambda_function.remediate_findings.environment[0].variables.AUTO_REMEDIATE == "false"
    error_message = "Remediation must default to notify only."
  }
  assert {
    condition     = aws_ssm_patch_group.linux.patch_group != aws_ssm_patch_group.windows.patch_group
    error_message = "OS patch groups must differ."
  }
  assert {
    condition     = length(aws_instance.ssm_test) == 0
    error_message = "The test instance must be optional."
  }
  assert {
    condition     = !aws_config_remediation_configuration.restricted_ssh.automatic
    error_message = "Config must not race the Lambda SG remediation."
  }
}

run "explicit_opt_in" {
  command = plan
  variables {
    enable_auto_remediation = true
  }
  assert {
    condition     = aws_cloudwatch_event_rule.restricted_ports_automation[0].state == "DISABLED"
    error_message = "Legacy direct SG automation must stay disabled even after opt-in."
  }
  assert {
    condition     = aws_lambda_function.remediate_findings.reserved_concurrent_executions == 1
    error_message = "SG writers must be serialized."
  }
}

run "private_ssm_instance" {
  command = plan
  variables {
    enable_ssm_test_instance = true
    ssm_test_subnet_id       = "subnet-0123456789abcdef0"
    ssm_test_https_cidrs     = ["10.0.0.0/16"]
  }
  assert {
    condition     = !aws_instance.ssm_test[0].associate_public_ip_address && aws_instance.ssm_test[0].metadata_options[0].http_tokens == "required" && aws_instance.ssm_test[0].root_block_device[0].encrypted
    error_message = "The optional test instance must be private, encrypted and require IMDSv2."
  }
  assert {
    condition     = aws_instance.ssm_test[0].tags.PatchGroup == aws_ssm_patch_group.linux.patch_group
    error_message = "The AL2023 test instance must use the Linux patch group."
  }
}


run "dedicated_private_network" {
  command = plan
  variables { enable_ssm_test_instance = true }
  assert {
    condition     = aws_instance.ssm_test[0].subnet_id == aws_subnet.private.id && !aws_subnet.private.map_public_ip_on_launch && aws_vpc.deprof.enable_dns_support && aws_vpc.deprof.enable_dns_hostnames
    error_message = "The default test instance must use the new private DNS-enabled VPC."
  }
  assert {
    condition     = length(aws_vpc_security_group_egress_rule.test_endpoints) == 1 && length(aws_vpc_security_group_egress_rule.test_packages) == 1 && toset(keys(aws_vpc_endpoint.ssm)) == toset(["ssm", "ssmmessages", "logs"])
    error_message = "Private SSM and package access must exist without internet routing."
  }
  assert {
    condition     = !strcontains(aws_vpc_endpoint.packages.policy, "s3:PutObject") && strcontains(aws_vpc_endpoint.packages.policy, "al2023-repos-eu-west-2-de612dc2")
    error_message = "Approved package access must be read only and include the regional AL2023 repository."
  }
  assert {
    condition     = alltrue([for resource in jsondecode(aws_vpc_endpoint.packages.policy).Statement[0].Resource : !strcontains(trimsuffix(resource, "/*"), "*")])
    error_message = "Package allowlists must use exact buckets, never wildcard bucket names."
  }

}

run "account_defaults_and_logging_are_opt_in" {
  command = plan
  assert {
    condition     = length(aws_s3_account_public_access_block.account) == 0 && length(aws_ebs_encryption_by_default.account) == 0 && length(aws_bedrock_model_invocation_logging_configuration.main) == 0
    error_message = "Account-wide settings and invocation logging must default to unmanaged."
  }
}

run "explicit_account_opt_in" {
  command = plan
  variables {
    manage_account_security_defaults  = true
    enable_bedrock_invocation_logging = true
  }
  assert {
    condition     = aws_s3_account_public_access_block.account[0].block_public_policy && aws_ebs_encryption_by_default.account[0].enabled && aws_bedrock_model_invocation_logging_configuration.main[0].logging_config[0].text_data_delivery_enabled
    error_message = "Explicit opt-in must retain account protections and logging."
  }
}

run "account_mismatch_is_rejected" {
  command = plan
  variables { expected_account_id = "999999999999" }
  expect_failures = [data.aws_caller_identity.current]
}

run "budgets_and_failure_delivery" {
  command = plan
  variables {
    budgets = { operations = { monthly_limit_usd = 100, email_addresses = ["billing@example.com"] } }
  }
  assert {
    condition     = toset([for n in aws_budgets_budget.monthly["operations"].notification : n.notification_type]) == toset(["ACTUAL", "FORECASTED"])
    error_message = "Both actual and forecast notifications are required."
  }
  assert {
    condition     = aws_lambda_function.remediate_findings.dead_letter_config[0].target_arn == aws_sqs_queue.failures["remediation"].arn && aws_cloudwatch_event_target.securityhub_remediation.dead_letter_config[0].arn == aws_sqs_queue.failures["eventbridge"].arn && length(aws_cloudwatch_metric_alarm.async_failures) >= 8
    error_message = "Asynchronous execution and delivery failures need DLQs and alarms."
  }
}
