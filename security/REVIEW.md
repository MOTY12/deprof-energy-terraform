# Checkov review: original 35 findings

Reviewed 2026-12-02. Raw Checkov remains unsuppressed. Exact check/file/resource exceptions, rationale, compensating controls and a 2027-03-02 re-review deadline are in `checkov-exceptions.json`. They are engineering design exceptions, not a claim that a scanner passed or external compliance approval was granted. Deployment reviewers must assess the residual risks.

## Every original finding

1. **CKV_AWS_252 — `aws_cloudtrail.main`**: Documented exception: CloudTrail delivery SNS is not a compliance alert. Existing Security Hub/Config/GuardDuty event notifications and change alarms implement the requested alert workflow without noisy per-log delivery messages.
2. **CKV_AWS_111 — `aws_iam_policy_document.kms`**: Documented exception: KMS administration delegates to this account root. EventBridge encrypted SNS/SQS integration requires a service-specific grant without the unsupported SNS SourceArn/SourceAccount KMS conditions.
3. **CKV_AWS_356 — `aws_iam_policy_document.kms`**: Documented exception: The key policy resource wildcard refers only to this KMS key; substituting the key ARN into its own defining document creates a circular dependency and provides no additional key boundary.
4. **CKV_AWS_109 — `aws_iam_policy_document.kms`**: Documented exception: This is a KMS key policy, where Resource star means only the attached key. Account-root delegation is the standard recovery/IAM delegation mechanism, not an arbitrary public principal.
5. **CKV_AWS_50 — `aws_lambda_function.remediate_findings`**: Fixed: active X-Ray tracing on both functions with scoped writer-role permissions.
6. **CKV_AWS_117 — `aws_lambda_function.remediate_findings`**: Documented exception: These two service-integration Lambdas call AWS control-plane APIs and need no application VPC access. A VPC would require NAT or many additional endpoints without removing their IAM API authority.
7. **CKV_AWS_116 — `aws_lambda_function.remediate_findings`**: Fixed: encrypted per-function DLQs, explicit retries and delivery/backlog alarms.
8. **CKV_AWS_272 — `aws_lambda_function.remediate_findings`**: Documented exception: AWS Signer enforcement needs a separate signed-artifact build/release workflow. Enabling enforcement on the current unsigned source archives would break deployment. This supply-chain risk is retained explicitly.
9. **CKV_AWS_50 — `aws_lambda_function.config_rule`**: Fixed: active X-Ray tracing on both functions with scoped writer-role permissions.
10. **CKV_AWS_117 — `aws_lambda_function.config_rule`**: Documented exception: These two service-integration Lambdas call AWS control-plane APIs and need no application VPC access. A VPC would require NAT or many additional endpoints without removing their IAM API authority.
11. **CKV_AWS_116 — `aws_lambda_function.config_rule`**: Fixed: encrypted per-function DLQs, explicit retries and delivery/backlog alarms.
12. **CKV_AWS_272 — `aws_lambda_function.config_rule`**: Documented exception: AWS Signer enforcement needs a separate signed-artifact build/release workflow. Enabling enforcement on the current unsigned source archives would break deployment. This supply-chain risk is retained explicitly.
13. **CKV_AWS_355 — `aws_iam_role_policy.servicecatalog_launch`**: Documented exception: Service Catalog must inspect templates before a stack exists. GetTemplateSummary in that context and ValidateTemplate need wildcard access; stack mutation is separately limited to local SC-* stacks.
14. **CKV2_AWS_3 — `aws_guardduty_detector.main`**: Documented exception: This is a single-account regional governance repository, not the organization delegated-administrator stack. It must not change organization-wide GuardDuty configuration from this deployment.
15. **CKV2_AWS_62 — `aws_s3_bucket.this["cloudtrail"]`**: Documented exception: No application consumes bucket object-created events. Adding an unused S3 notification destination would not strengthen this control-plane audit and compliance workflow.
16. **CKV2_AWS_62 — `aws_s3_bucket.this["config"]`**: Documented exception: No application consumes bucket object-created events. Adding an unused S3 notification destination would not strengthen this control-plane audit and compliance workflow.
17. **CKV2_AWS_62 — `aws_s3_bucket.this["service_catalog"]`**: Documented exception: No application consumes bucket object-created events. Adding an unused S3 notification destination would not strengthen this control-plane audit and compliance workflow.
18. **CKV_AWS_18 — `aws_s3_bucket.this["cloudtrail"]`**: Fixed: all three existing buckets deliver access logs to the dedicated private logging sink.
19. **CKV_AWS_18 — `aws_s3_bucket.this["config"]`**: Fixed: all three existing buckets deliver access logs to the dedicated private logging sink.
20. **CKV_AWS_18 — `aws_s3_bucket.this["service_catalog"]`**: Fixed: all three existing buckets deliver access logs to the dedicated private logging sink.
21. **CKV2_AWS_61 — `aws_s3_bucket.this["cloudtrail"]`**: Scanner association corrected for log lifecycles; template bucket now aborts abandoned multipart uploads without expiring templates.
22. **CKV2_AWS_61 — `aws_s3_bucket.this["config"]`**: Scanner association corrected for log lifecycles; template bucket now aborts abandoned multipart uploads without expiring templates.
23. **CKV2_AWS_61 — `aws_s3_bucket.this["service_catalog"]`**: Scanner association corrected for log lifecycles; template bucket now aborts abandoned multipart uploads without expiring templates.
24. **CKV2_AWS_6 — `aws_s3_bucket.this["cloudtrail"]`**: Scanner association corrected; all four public access blocks remain enabled on all existing buckets.
25. **CKV2_AWS_6 — `aws_s3_bucket.this["config"]`**: Scanner association corrected; all four public access blocks remain enabled on all existing buckets.
26. **CKV2_AWS_6 — `aws_s3_bucket.this["service_catalog"]`**: Scanner association corrected; all four public access blocks remain enabled on all existing buckets.
27. **CKV_AWS_145 — `aws_s3_bucket.this["cloudtrail"]`**: Fixed for audit buckets: default SSE-KMS plus Config role/service KMS delivery permissions.
28. **CKV_AWS_145 — `aws_s3_bucket.this["config"]`**: Fixed for audit buckets: default SSE-KMS plus Config role/service KMS delivery permissions.
29. **CKV_AWS_145 — `aws_s3_bucket.this["service_catalog"]`**: Documented exception: This bucket intentionally uses AES256 SSE-S3 rather than customer-managed KMS: log delivery sinks avoid extra key-delivery dependencies; the Service Catalog template bucket preserves template ingestion compatibility and stores no secrets.
30. **CKV_AWS_144 — `aws_s3_bucket.this["cloudtrail"]`**: Documented exception: Cross-Region replication is a disaster-recovery design choice requiring a destination account/Region, retention and budget decisions not supplied for this single-Region deployment.
31. **CKV_AWS_144 — `aws_s3_bucket.this["config"]`**: Documented exception: Cross-Region replication is a disaster-recovery design choice requiring a destination account/Region, retention and budget decisions not supplied for this single-Region deployment.
32. **CKV_AWS_144 — `aws_s3_bucket.this["service_catalog"]`**: Documented exception: Cross-Region replication is a disaster-recovery design choice requiring a destination account/Region, retention and budget decisions not supplied for this single-Region deployment.
33. **CKV_AWS_21 — `aws_s3_bucket.this["cloudtrail"]`**: Scanner association corrected; explicit versioning on all existing buckets remains enabled.
34. **CKV_AWS_21 — `aws_s3_bucket.this["config"]`**: Scanner association corrected; explicit versioning on all existing buckets remains enabled.
35. **CKV_AWS_21 — `aws_s3_bucket.this["service_catalog"]`**: Scanner association corrected; explicit versioning on all existing buckets remains enabled.

## Additions and current gate

The combined root/bootstrap scan currently has 25 raw findings. Every remaining exact resource/check is documented in the JSON register, including new state/log buckets. There are no global skips or inline suppression comments. The CI gate rejects unexpected resources, expired exceptions, skipped checks, malformed/truncated reports and parser errors. The raw report is retained as an artifact.

Bootstrap log sinks intentionally do not log to themselves, preventing recursive logging. SSE-S3 for log sinks is compatible with delivery; it still provides encryption at rest. No CRR or unused object-event consumers are created. Default S3 bucket SSE-KMS changes affect new writes only, and do not re-encrypt old versions.

Private SSM endpoints permit only the managed-node role, and the S3 gateway permits read-only approved artifacts, including presigned downloads. IAM still authorizes service requests: endpoint policies never grant permissions by themselves. Package buckets use exact names, including the verified eu-west-2 patch artifact pair; a Region change requires explicitly approved regional names rather than wildcard bucket suffixes.

Code signing, regional disaster recovery, organization-level GuardDuty and real AWS service compatibility remain deployment-owner review items. Exceptions expire and should be reconsidered when adding payloads, principals, networks or release tooling.
