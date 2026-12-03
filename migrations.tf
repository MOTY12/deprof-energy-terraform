# Existing operators: set the corresponding opt-in true before planning an upgrade.
# prevent_destroy deliberately blocks turning an already-managed account setting off.
moved {
  from = aws_s3_account_public_access_block.account
  to   = aws_s3_account_public_access_block.account[0]
}
moved {
  from = aws_ebs_encryption_by_default.account
  to   = aws_ebs_encryption_by_default.account[0]
}
moved {
  from = aws_bedrock_model_invocation_logging_configuration.main
  to   = aws_bedrock_model_invocation_logging_configuration.main[0]
}
