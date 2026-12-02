# Change inventory and verification

Existing Terraform resource names/addresses are preserved. No AWS apply, destroy,
account mutation or live integration run was performed. The legacy EventBridge
resources retain their `[0]` addresses and stay disabled. Changed patch-group
associations require deliberate instance retagging; review the plan before deployment.
The untracked local `terraform.tfvars` was left untouched and is now ignored.

## Every modified or added file

- `README.md`: deployment prerequisites, consistent Region commands, safe ownership/opt-in, patch migration, private SSM validation, IAM/KMS rationale, testing, rollback and evidence instructions.
- `CHANGES.md` (new): this full file inventory and verification/blocker report.
- `.gitignore` (new): exclude local variables, state, saved plans, provider caches, ZIPs, bytecode, environments and private evidence.
- `.terraform.lock.hcl` (new): signed registry provider selections/checksums for repeatable installs (AWS 6.74.0 and archive 2.8.1, within existing constraints).
- `build/.gitkeep` (new): ensure the archive output directory exists on a fresh clone.
- `backend.tf.example`: document secure pre-existing state storage and Region alignment; native locking matches the Terraform minimum.
- `versions.tf`: require Terraform 1.10+, matching backend native locking and mock-provider tests.
- `variables.tf`: remediation defaults false; add explicit bucket allowlist and optional private test-instance inputs; validate restricted ports and required test network inputs; document OS group naming.
- `terraform.tfvars.example`: notify-only default and optional test-network/allowlist examples, retaining eu-west-2.
- `lambda.tf`: package only each index.py, restrict mutation IAM by group tag/bucket allowlist, serialize SG writes, bound Config concurrency, pass account/allowlist, add Config history read permission and restrict EventBridge invoke to the account.
- `lambda/remediate_findings/index.py`: check control/account/Region/workflow, require resource opt-in, aggregate finding outcomes, verify mutations, deduplicate within a batch and safely replay current-state operations; failures stay NEW and retry; never set RESOLVED; report partial update errors.
- `lambda/config_rule_s3_data_protection/index.py`: retrieve full oversized history at capture time, check state identity, reject unavailable history, handle deletion/out-of-scope and failed evaluations; fall back to resource ID for bucket name.
- `config.tf`: restrict recorder role trust to the current account.
- `eventbridge.tf`: limit automatic controls to the implemented EC2.13/EC2.14/S3.8 behaviors; retain the legacy SSM resources at their existing addresses with their rule always disabled.
- `remediation.tf`: retain Config runbooks as manual-only to prevent overlapping writers and account-wide automatic actions; tag-scope ingress writes, allowlist S3 writes and remove unnecessary nested Automation permissions.
- `kms.tf`: scope CloudTrail encryption context to this trail, separate DescribeKey, restrict Logs encryption contexts to project log prefixes and separate the required EventBridge/SNS grant from CloudWatch account conditions.
- `sns.tf`: separate EventBridge service publishing from CloudWatch conditions so encrypted alerts can work with AWS-supported policy semantics.
- `service_catalog.tf`: scope CloudFormation stack operations to local SC-* stacks; isolate pre-stack template inspection; add bucket read-back permissions needed by CloudFormation.
- `s3.tf`: abort abandoned multipart log uploads after seven days without changing stored audit-object retention or encryption architecture.
- `systems_manager.tf`: separate AL2023/Windows patch groups; point patch scan/window to their OS-specific values; restrict agent/inventory associations to approved patch groups.
- `ec2_test.tf` (new): optional small private AL2023 instance using the existing SSM profile, explicit HTTPS egress, no ingress/public IP/key, IMDSv2, encrypted gp3 disk and the Linux patch group.
- `outputs.tf`: expose deployment Region, OS patch-group names and optional test-instance ID; correct instance-profile instructions.
- `requirements-dev.txt` (new): compatible pinned boto3/Checkov versions; CI uses Python 3.12.
- `.github/workflows/validate.yml` (new): read-only, credential-free PR/push/manual fmt, init, validate, mock plan tests, Python regression tests and full Checkov scan; retain scan output as an artifact; never apply or run live integration tests.
- `tests/safety.tftest.hcl` (new): three plan-only tests of safe defaults, exclusive SG ownership and secure optional SSM instance; mocked AWS, real archive provider.
- `tests/test_lambdas.py` (new): twenty offline AWS-boundary regression checks for compliance and safe remediation/error behavior.
- `scripts/integration.py` (new): explicitly enabled sandbox tests for Config detection/recovery, deployed Lambda replay, Security Hub workflow, SNS receipt, Lambda logging and CloudTrail audit; unique unattached/empty fixtures, account/mode checks, bounded waits, private evidence manifest and exact-ID cleanup.

## Terraform validation

- Registry-backed `terraform init -backend=false -input=false`: passed.
- `terraform fmt -check -recursive`: passed.
- `terraform validate`: passed.
- `terraform test`: all 3 plan-only tests passed; no apply operations.
- Clean source-copy init/validate/mock plan tests: passed without local tfvars,
  state, ZIPs or an existing .terraform directory. The clean-copy install reused
  downloaded providers against the lockfile; the initial repository install used
  signed registry downloads. Both generated archives contain exactly `index.py`.
- `git diff --check`: passed.

The environment's sandbox prevented provider process startup/network resolution;
read-only local validation/download commands succeeded outside that sandbox.
A real AWS-backed plan still requires the operator's configured credentials,
correct deployment inputs and backend access. Mock plans do not demonstrate
that AWS will accept every service policy or that an existing account is free
of singleton/resource conflicts. Review the real plan before deployment.

## Lambda regression checks

All 20 offline tests passed. Python compilation and integration CLI argument/help
checks passed. Validation dependencies ran in an isolated temporary Python 3.9
environment because the host default is an experimental Python 3.15 with
incompatible dependency builds; the project runtime and CI use Python 3.12.

## Security checks

Checkov 3.2.495: **328 passed, 35 failed, 0 skipped, 0 parsing errors**.
No findings were suppressed. CI deliberately fails until these findings are
resolved or reviewed exceptions are explicitly agreed. The full JSON report is
available from the CI security artifact after a run.

Remaining findings, grouped by check and affected resources:

- CKV_AWS_109, CKV_AWS_111, CKV_AWS_356: KMS key-policy account administration/delegation and required wildcard key-policy resources. These need contextual policy review; key-policy `Resource="*"` denotes the attached key, rather than every key in the account.
- CKV_AWS_355: Service Catalog pre-stack GetTemplateSummary/ValidateTemplate wildcard access. Stack mutation itself is now restricted to local SC-* stacks; review template-inspection context separately.
- CKV_AWS_50 (2), CKV_AWS_116 (2), CKV_AWS_117 (2), CKV_AWS_272 (2): both Lambdas retain the existing architecture without X-Ray, DLQs, VPC placement or code-signing enforcement. VPC/code-signing require network/build decisions; a DLQ is a recommended follow-up for exhausted asynchronous retries.
- CKV_AWS_252: CloudTrail has no direct SNS delivery notification topic; existing event/alarm notifications remain. This differs from the current event-driven alert design.
- CKV2_AWS_3: GuardDuty is a regional account detector, without organization-wide administration/Region policy enforcement in this module.
- CKV_AWS_18 (3), CKV_AWS_144 (3), CKV_AWS_145 (3), CKV2_AWS_62 (3): the three existing buckets lack access logging, cross-Region replication, bucket-default SSE-KMS and event notifications. Default encryption remains SSE-S3, while CloudTrail explicitly uses its KMS key. Adding replication/log destinations and changing bucket encryption needs service permissions, cost and retention review.
- CKV_AWS_21 (3), CKV2_AWS_6 (3): apparent scanner graph failures across for_each associations: explicit versioning and all four bucket public-access blocks exist in `s3.tf`. Confirm their live values in deployment evidence.
- CKV2_AWS_61 (3): apparent association failures for the two log bucket lifecycle resources plus a real absence of lifecycle on the Service Catalog template bucket. Template retention is preserved.

## Integration tests and remaining blockers

Live tests were **not run**: no dedicated sandbox account/VPC and deployed stack
were supplied. Run the README commands with the expected account/Region, first
in notify-only mode, then after a separately reviewed remediation opt-in.
Native Security Hub eventual detection, email delivery, CloudTrail S3 integrity,
SSM connectivity/patch scans and actual IAM/KMS service compatibility remain
operator validation steps. The script uses a synthetic finding and direct replay
for deterministic Lambda verification and also imports it for EventBridge delivery;
it does not substitute for native control evaluation evidence.
