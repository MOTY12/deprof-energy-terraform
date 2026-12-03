mock_provider "aws" {
  mock_data "aws_caller_identity" { defaults = { account_id = "123456789012" } }
  mock_data "aws_partition" { defaults = { partition = "aws" } }
  mock_resource "aws_s3_bucket" {
    override_during = plan
    defaults        = { arn = "arn:aws:s3:::deprof-validation-state" }
  }
  mock_resource "aws_kms_key" {
    override_during = plan
    defaults        = { arn = "arn:aws:kms:eu-west-2:123456789012:key/00000000-0000-0000-0000-000000000000" }
  }
}
variables {
  expected_account_id    = "123456789012"
  bucket_name            = "deprof-validation-state"
  state_access_role_arns = ["arn:aws:iam::123456789012:role/validation"]
}
run "secure_native_locking_backend" {
  command = plan
  assert {
    condition     = aws_s3_bucket_versioning.state.versioning_configuration[0].status == "Enabled" && aws_s3_bucket_public_access_block.state.block_public_policy && output.backend_configuration.use_lockfile && output.backend_configuration.encrypt
    error_message = "State must be versioned, protected, encrypted and use native locking."
  }
  assert {
    condition     = one(aws_s3_bucket_server_side_encryption_configuration.state.rule).apply_server_side_encryption_by_default[0].sse_algorithm == "aws:kms"
    error_message = "State must use the dedicated KMS key."
  }
}

run "wrong_bootstrap_account" {
  command = plan
  variables {
    expected_account_id    = "999999999999"
    state_access_role_arns = ["arn:aws:iam::999999999999:role/validation"]
  }
  expect_failures = [data.aws_caller_identity.current]
}
