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
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:eu-west-2:123456789012:key/00000000-0000-0000-0000-000000000000" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/test" }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:eu-west-2:123456789012:test" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:eu-west-2:123456789012:function:test" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:eu-west-2:123456789012:log-group:test" }
  }
  mock_resource "aws_bedrock_guardrail" {
    defaults = { guardrail_arn = "arn:aws:bedrock:eu-west-2:123456789012:guardrail/test" }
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
  alert_email       = "validation@example.com"
  bedrock_model_ids = ["amazon.titan-text-express-v1"]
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
