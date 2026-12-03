# Deprof Energy AWS Cloud Operations Competency

This repository preserves the existing Terraform architecture: AWS Config managed and custom rules, Security Hub, GuardDuty, EventBridge, Lambda and manual SSM remediation, encrypted SNS alerts, CloudTrail and CloudWatch audit evidence, Patch Manager, Service Catalog and Bedrock governance. Existing names are retained; the three opt-in account-setting addresses have explicit Terraform moved blocks. The optional SSM validation instance is disabled by default.

## Deployment prerequisites

- Terraform **1.11+** (native S3 locking and plan-phase test overrides), Python **3.12** for tests, and AWS CLI v2. Commit `.terraform.lock.hcl`; upgrades should be reviewed explicitly.
- Set the required `expected_account_id` to the approved 12-digit account ID in **both** root and bootstrap inputs. Provider `allowed_account_ids` and caller identity postconditions reject mismatches. Backend configuration has its own account restriction because backend authentication happens before provider configuration.
- An approved AWS account and credentials with the deployment permissions needed for these services. Prefer a dedicated assumed deployment role and temporary credentials; do not store credentials in tfvars or Git. Lambda roles are not deployment roles.
- Use **eu-west-2** consistently by default. For another Region, change `region` in tfvars, the backend Region if the state bucket moves, CLI environment, CI test environment and integration `--region` together. The state bucket can intentionally live elsewhere, but its backend Region must match its actual location. Backend settings cannot interpolate `var.region`.
- Confirm quotas, Bedrock model/Guardrail availability and model IDs in that Region, and SNS email confirmation. Enabling AWS services and the optional instance incurs charges.
- Inventory existing Config recorders/delivery channels, Security Hub, GuardDuty, account public access settings, EBS defaults and Bedrock invocation logging before deployment. These have account/Region singleton constraints. **Import and reconcile existing resources; do not delete them to make deployment succeed.** For example: `terraform import aws_securityhub_account.main ACCOUNT_ID`, `terraform import aws_guardduty_detector.main DETECTOR_ID`. Use the existing recorder/channel names when importing, and review all changes before proceeding.
- Account-wide S3 Block Public Access and regional EBS encryption defaults require `manage_account_security_defaults=true`. Bedrock invocation logging requires `enable_bedrock_invocation_logging=true`; both default false for new deployments. Regional Config/Security Hub/GuardDuty detection remains part of the existing architecture. This module is intended for one governance deployment per account/Region, not overlapping copies.
- For remote state, use the separate `bootstrap/` root described below, or an equivalent pre-existing private backend. Never use an evidence bucket as the state bucket. Back up the existing state before any backend migration.

## Existing-deployment migration

Before the first upgrade plan, set `manage_account_security_defaults=true` if this state already owns the S3 account block and EBS default, and `enable_bedrock_invocation_logging=true` if it owns the Bedrock logging singleton. `migrations.tf` moves those addresses to `[0]` without recreating them. `prevent_destroy` blocks accidental removal/reset when an existing operator leaves the new flags false. New deployments leave both flags false unless account ownership is explicitly approved.

To hand an existing setting back to another administrator while leaving AWS unchanged: back up state, agree the handoff, set the flag false, and deliberately remove only the corresponding state address (for example `terraform state rm 'aws_ebs_encryption_by_default.account[0]'`, using its actual address from `terraform state list`). Review the next plan and the live setting. Do not remove lifecycle guards or apply a reset just to bypass the migration block. Detaching stops drift management; it does not disable the AWS setting. Bedrock log group/role resources are retained even when its singleton configuration is unmanaged.

## Separate backend bootstrap

`bootstrap/` is an independent root with its own provider lockfile, inputs and mock tests. It creates a dedicated rotating KMS key, versioned SSE-KMS state bucket, public access blocks, bucket-owner enforcement, TLS/approved-role boundaries and access-log sink. State/key/log buckets have destruction guards; state versions are never automatically expired. Native locking is enabled in the **consumer backend configuration**, not by creating a DynamoDB table or S3 object in the bootstrap.

```bash
cp bootstrap/terraform.tfvars.example bootstrap/terraform.tfvars
# Fill in account, bucket name and exact same-account IAM role ARNs.
# Include the current bootstrap/admin role before setting the bucket policy.
terraform -chdir=bootstrap init
terraform -chdir=bootstrap validate
terraform -chdir=bootstrap plan -out=backend.tfplan
# Separate operator action after reviewing that plan:
# terraform -chdir=bootstrap apply backend.tfplan
```

After an operator has created the backend, attach the emitted `state_access_policy` through the roles' owning IAM configuration. The role boundary in the bucket policy does not grant permissions by itself. Keep bootstrap administrator rights separate from routine state read/write rights. State object deletion is excluded from the routine policy; lock-object deletion is allowed. The generated policy/config support the default workspace and the specified state key; non-default workspaces need explicit path/IAM design.

```bash
terraform -chdir=bootstrap output -raw backend_hcl > backend.generated.hcl
cp backend.tf.example backend.tf
# The generated values override the example placeholders, including account/KMS.
terraform init -backend-config=backend.generated.hcl
# If root state already exists, use an operator-reviewed init -migrate-state instead.
```

Protect/bootstrap state with encrypted local storage and backups or a separate pre-existing administrative backend. Do not move bootstrap state into the bucket it manages. Keep state, plans and input files out of Git. A root rollback never destroys this backend; recover a known-good object version under an exclusive lock only after reconciling AWS resources.

## Initialize, validate and plan

```bash
export AWS_PROFILE=deprof-sandbox
export AWS_REGION=eu-west-2
export AWS_DEFAULT_REGION="$AWS_REGION"
aws sts get-caller-identity
cp terraform.tfvars.example terraform.tfvars
# Replace expected_account_id, alert_email and bedrock_model_ids placeholders; keep remediation false.
# Optional: copy backend.tf.example to backend.tf and fill in the existing state bucket.
terraform init
terraform fmt -check -recursive
terraform validate
terraform plan -out=deprof.tfplan
terraform show deprof.tfplan
```

Lambda archives are generated by the archive provider from each `index.py`; the tracked `build/.gitkeep` supplies the destination directory on a fresh clone. There are no prebuilt ZIPs, shell packaging steps or provisioners. The Python runtime supplies boto3. Packaging a single source file also excludes local bytecode and test dependencies.

A real plan requires valid AWS credentials, the required input values, provider registry connectivity and access to any configured backend. Offline graph planning is covered by the mock-provider tests below. Saved plans and state can contain sensitive values; keep them private. Deployment is a separate operator action after reviewing the plan: `terraform apply deprof.tfplan`. Neither CI nor the integration script runs apply.

## Safe remediation ownership

`enable_auto_remediation = false` is the default in both Terraform and the example. The Lambda reports findings and publishes SNS notifications in this mode.

Automatic mutations require **both** the global flag and resource approval:

- Security groups must carry `DeprofRemediation=true`. IAM independently enforces that tag on ingress revocation. Only public IPv4/IPv6 ranges covering `restricted_ports` are removed; private CIDRs and unrelated rules remain. Test using an unattached group before approving operational groups.
- S3 bucket names must be listed in `remediation_bucket_names`. The default list is empty. IAM scopes bucket access to the explicit list. The Lambda only enables the four bucket public access protections.

The Lambda handles `EC2.13`, `EC2.14` and `S3.8`. `EC2.18` and `EC2.19` still produce high/critical alerts where applicable, but are excluded from automatic remediation because their full control requirements exceed this restricted-port fixer. Do not interpret a notification as proof of compliance.

Config remediation configurations are retained as **manual-only**, including account password and EBS-default actions. The legacy direct EventBridge-to-SSM security-group rule remains **disabled**, including when global remediation is enabled. The Lambda is the sole automatic security-group writer; it serializes invocations, caches resources within a batch and re-reads current rules on retries. An already-removed rule is accepted only after checking that no targeted public ingress remains. Do not enable the legacy route or manually run overlapping automation during Lambda testing.

The Lambda updates each finding once after processing its resources. Failures remain `NEW`, are reported and cause invocation failure for retry; successful or notify-only handling is `NOTIFIED`. It **never sets `RESOLVED`**. AWS Security Hub compliance re-evaluation owns resolution. Security Hub partial update failures and Config failed evaluations also cause errors instead of silent success. Check Lambda errors/throttles and EventBridge failed invocations; retries are explicit and bounded; failures go to encrypted queues described below for investigation and safe replay.

## Systems Manager and patch targeting

Attach the existing `ec2_instance_profile` output only to approved managed instances. Tag each instance with **one** `PatchGroup` value:

- Amazon Linux **2023**: `deprof-operations-amazon-linux-2023` (Amazon Linux 2023 baseline).
- Windows: `deprof-operations-windows` (Windows baseline).

Values are derived from `patch_group`; use `terraform output patch_groups` for custom deployments. Amazon Linux 2 requires its own baseline/group and is not covered by the AL2023 group. Migrate existing instances from `Patch Group=deprof-operations` deliberately before the next window; do not retain a conflicting `Patch Group` tag alongside `PatchGroup`. Instances with only the old tag are no longer targets. Patch scanning, agent updates, inventory and the maintenance window target only these two approved groups. The existing Sunday 01:00 UTC installation window can reboot instances; coordinate maintenance first.

For optional SSM validation, set `enable_ssm_test_instance=true` and leave `ssm_test_subnet_id=null` to use the newly provisioned private subnet. The instance is AL2023 `t3.micro`, with no public IP, no inbound rules or SSH key, IMDSv2, encrypted gp3 storage, monitoring and the existing SSM role. Existing `ssm_test_subnet_id` overrides and their explicit HTTPS CIDRs remain supported; endpoints in the new VPC cannot serve another VPC's subnet. Operators must retain endpoint/DNS/package connectivity in the existing network. Changing an existing instance's subnet is a replacement: keep its current override unless replacement is explicitly approved.

```bash
INSTANCE_ID=$(terraform output -raw ssm_test_instance_id)
aws ssm describe-instance-information --filters "Key=InstanceIds,Values=$INSTANCE_ID"
aws ssm send-command --instance-ids "$INSTANCE_ID" --document-name AWS-RunPatchBaseline \
  --parameters 'Operation=Scan,RebootOption=NoReboot'
```

The instance participates in the configured patch window, which can install patches/reboot; disable the optional instance through a reviewed plan after validation to avoid ongoing cost.

## Dedicated private network and approved packages

The module provisions a DNS-enabled VPC (`10.84.0.0/16`, configurable), one `/24` private subnet, its own route table/association, a closed default SG and encrypted VPC flow logs. There is no internet gateway, NAT gateway, public IP or `0.0.0.0/0` route. This is a single-AZ validation network, not a highly available application network; validate CIDR overlap before adding peering or other connections.

Private DNS interface endpoints provide `ssm`, `ssmmessages` and CloudWatch `logs`. TLS ingress is allowed only from the optional test-instance SG, and endpoint policies permit only the managed-node IAM role. `enable_legacy_ec2messages_endpoint=true` adds the legacy service only where supported/needed by older agents. No EC2/VSS or KMS Session Manager endpoint is implied by this configuration. See [AWS SSM endpoint requirements](https://docs.aws.amazon.com/systems-manager/latest/userguide/setup-create-vpc.html).

A regional S3 gateway endpoint adds the service-prefix-list route. Instance HTTPS egress uses that prefix list; its endpoint policy and instance role permit only `GetObject` from regional SSM/patch artifact buckets and `al2023-repos-REGION-de612dc2`. Public AWS repositories and presigned patch downloads require `Principal="*"` in that read-only endpoint policy; it does not grant access to arbitrary buckets or writes. Explicit extra exact bucket ARNs use `additional_package_bucket_arns`, and must be reviewed for content trust. Patch snapshot/document buckets use exact AWS-owned names for eu-west-2; another Region requires verified `ssm_patch_bucket_names` from the [AWS regional patch bucket reference](https://docs.aws.amazon.com/systems-manager/latest/userguide/patch-operations-s3-buckets.html). AL2023 package signature verification stays enabled; no extra repositories or unverified packages are installed. AWS bucket naming can change: validate current [SSM artifacts](https://docs.aws.amazon.com/systems-manager/latest/userguide/ssm-agent-technical-details.html) during live testing.

This route supports the AL2023 SSM test, not public Windows Update, third-party CDN repositories or arbitrary internet services. Existing Windows nodes must retain their approved WSUS/package connectivity; do not attach them to this subnet and assume public update servers will work. Restrictive CIDRs on an existing-subnet override are not an internet proxy. Diagnose using SSM managed-node status, endpoint private DNS, endpoint SG rules, VPC flow logs and a no-reboot `AWS-RunPatchBaseline` Scan before enabling installations.

## Budgets and cost considerations

`budgets={}` creates no budget. Configure named monthly USD budgets with a positive limit and email recipients; each sends actual-spend alerts at 80% and forecast alerts at 100% by default. Thresholds and AWS Budget cost filters are configurable per budget. Without filters, spend is **whole-account**, not just Deprof. Tag filters need active cost-allocation tags and do not automatically include all charges. Verify delivery to the configured email recipients; the separate SNS compliance-alert subscription requires confirmation. These are notifications, not automated cost cutoffs; billing delay and insufficient history can delay alerts. Forecasts require about five weeks of history. See [AWS Budgets guidance](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-best-practices.html).

The three interface endpoints incur hourly and data-processing charges **even when the EC2 test is disabled**; the optional legacy endpoint adds another. S3 gateway endpoints have no extra endpoint charge. There is no NAT hourly/processing charge in this network. Also budget for EC2/gp3, detailed metrics, flow logs, audit/access-log storage, KMS requests/keys, X-Ray, DLQs, Security Hub/Config/GuardDuty and any opt-in Bedrock invocation logging. SSE-KMS/default encryption applies to new objects; old versions retain their previous encryption and retention. Budgets themselves can have service charges depending on usage/features. Check [PrivateLink pricing](https://aws.amazon.com/privatelink/pricing/) and [S3 gateway endpoint pricing behavior](https://docs.aws.amazon.com/vpc/latest/privatelink/gateway-endpoints.html) for the selected Region; the example USD 100 budget is not an estimate or spending cap.

## Asynchronous failure handling

Encrypted 14-day SQS queues isolate Lambda remediation failures, asynchronous Config evaluation failures, and EventBridge delivery failures. Lambda retries twice within one hour; EventBridge retries delivery up to ten times within one hour. Synchronous Lambda calls return their errors directly and do not use the asynchronous DLQ path. Queues deny insecure transport and automatic queue redrive; EventBridge can send only from the specific remediation rule. IAM permits each function to send only to its own queue. X-Ray tracing supports correlation.

Alarms cover queue backlog, remediation errors/throttles/dropped async events/DLQ errors, Config errors and failed EventBridge deliveries. Confirm the SNS subscription and test alarms before relying on delivery. In a sandbox, validate execution failure and delivery failure separately using controlled denied permissions or a failing test version; do not corrupt production IAM or disable the production function to manufacture evidence. No such failure injection runs in PR CI.

For replay, record the queue message, request/finding IDs, failure reason and timestamps, repair the cause, verify the resource still has opt-in approval, and replay the original finding event through the deployed Lambda. Lambda and EventBridge DLQ payloads/attributes differ; extract the original event, rather than passing the SQS receive envelope as a finding. Observe logs, workflow and resource state before deleting only the successfully handled message. Never mass-purge or bulk-redrive these queues. A queue is evidence, not proof of successful remediation; messages expire after 14 days.

## IAM and KMS review

Ingress mutation is limited to this account/Region and opt-in tags; bucket mutations use explicit names; SNS publishing, logs and KMS grants target the project resources. Config history retrieval and PutEvaluations require wildcard resources because their IAM actions do not support resource-level scoping ([AWS Config authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_config.html)). EC2 Describe APIs likewise require `*`. Manual account password/EBS runbooks inherently require account-level actions and stay manual. The unused nested Automation execution permissions were removed. Service Catalog stack mutation is limited to local `SC-*` stacks, while template inspection remains unscoped as required by those APIs. Bucket read-back permissions support CloudFormation stabilization.

CloudTrail data-key access is bound to this trail and its encryption context; DescribeKey is separate because it has no encryption context. CloudWatch Logs key access is limited to project log-group prefixes. Account-root key delegation is retained for IAM administration/recovery. AWS-managed Config, SSM and CloudWatch Agent policies remain for their standard service workflows; changes to them need a separate operational compatibility review.

EventBridge publishing to encrypted SNS requires a separate service grant without SourceAccount/SourceArn conditions in KMS, and a separate SNS grant without Condition blocks. CloudWatch keeps its account condition. This is an AWS integration constraint, not an unrestricted AWS principal grant. Restrict who can change rules, targets, topic policy and key policy. References: [SNS key management](https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.html), [EventBridge resource policies](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html).

The oversized Config evaluator fetches the full resource history at the notification capture time and checks configuration state identity before evaluation. Missing/mismatched history raises an error for retry; deleted and out-of-scope resources receive NOT_APPLICABLE. See [AWS oversized notifications](https://docs.aws.amazon.com/config/latest/developerguide/oversized-notification-example.html).

## Terraform validation

```bash
python3.12 -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
terraform init -backend=false
terraform fmt -check -recursive
terraform validate
terraform test
terraform -chdir=bootstrap init -backend=false
terraform -chdir=bootstrap validate
terraform -chdir=bootstrap test
```

The plan-only Terraform tests use a mocked AWS provider and real local ZIP generation. They check notify-only defaults, separate patch groups, absence of the optional instance, serialized Lambda execution and disabled competing SG automation. Additional cases cover the private network, opt-in account settings, account mismatch, Budgets and DLQ ownership. Bootstrap has separate security/account tests. They never apply resources. GitHub Actions performs these checks on pushes/PRs without AWS credentials and with read-only repository permissions.

## Lambda regression checks

```bash
python -m unittest discover -s tests -v
```

These mock AWS boundaries and cover failed/partial operations, duplicate deliveries, private-range preservation, no-opt-in behavior, bucket verification, finding update failures, Config oversized history, deleted resources and compliance results. They do not call AWS.

## Security checks

```bash
checkov --directory . --framework terraform --compact --skip-path tests --skip-download --soft-fail --output json > checkov-results.json
python scripts/check_security.py checkov-results.json security/checkov-exceptions.json
```

CI retains the unsuppressed raw scan, then fails on any finding without an exact current check/file/resource exception, or on parsing errors, skipped checks and malformed reports. The engineering exception register expires for re-review on 2027-03-02. [security/REVIEW.md](security/REVIEW.md) reviews every original finding and explains residual risks; a passing exception-aware gate is not a claim of zero raw findings or external compliance approval. No AWS credentials or automatic deployment are configured in CI.

## Integration tests

Use a **dedicated sandbox account** with this stack already deployed. These tests are intentionally separate from PR CI. They create a unique **unattached** security group and an empty private bucket, a temporary encrypted SQS notification subscriber and a low-severity synthetic Security Hub finding. They check Config noncompliance and bucket recovery, replay the deployed Lambda twice, assert Security Hub workflow, SNS delivery, Lambda logs and CloudTrail management audit events. A synthetic imported finding exercises wiring/handling; native Security Hub scheduled detection must also be captured separately and may take hours.

The test role needs read access to deployed Lambda configuration/logs and Config/CloudTrail/Security Hub, invoke access to this Lambda, SNS subscribe/unsubscribe to this topic, and fixture creation/cleanup rights for EC2 groups, S3 buckets, SQS and test findings. It does not need IAM policy mutation, account protection changes or instance launch rights. Restrict fixture names to `<prefix>-integration-*`; CloudTrail lookup and some service reads require `*` resources.

```bash
# Default deployment: assert detection and notify-only behavior, with no SG opt-in tag.
python scripts/integration.py --execute --account-id SANDBOX_ACCOUNT_ID \
  --region eu-west-2 --vpc-id SANDBOX_VPC_ID
# Separately, after an operator-reviewed sandbox deployment enabling remediation:
python scripts/integration.py --execute --account-id SANDBOX_ACCOUNT_ID \
  --region eu-west-2 --vpc-id SANDBOX_VPC_ID --expect-remediation
```

`--execute`, the expected account and Region are mandatory. The script checks deployed mode before creating fixtures. Each run has new identifiers and uses bounded waits (30 minutes per eventual-consistency check by default, configurable with `--timeout`). Account-level S3 protections are never modified by the script, and each fixture bucket enables its own block settings; no data is uploaded. Only this run's resource IDs are deleted in `finally`, and the synthetic finding is archived. A hard kill or lost credentials can prevent cleanup: inspect `evidence/<run>/results.json` and remove only the listed fixtures, verifying the IntegrationRun tag where applicable. Cleanup errors fail the run and preserve exact identifiers. The script never deletes objects to force bucket cleanup.

## Evidence collection

Keep `evidence/` private (it is ignored by Git). Record commit SHA, Terraform/provider versions, account ID, Region, UTC timestamps, mode and the reviewed plan. Export the integration `results.json`, which includes fixture IDs, SNS receipt, finding workflow, Lambda reports and the matching CloudTrail event. For the competency pack, additionally capture:

1. Config rule evaluations before/after, including resource IDs and ordering timestamps. For oversized notifications, preserve the source notification and matching history state ID.
2. Native Security Hub finding/control and subsequent service-generated compliance result; preserve failures as well as successes. A Lambda NOTIFIED update is not a passed control.
3. SNS confirmed email subscription and receipt of a correlated test alert; temporary SQS proves delivery to SNS subscribers but does not prove email delivery.
4. CloudWatch Lambda logs and metrics, EventBridge matched/failed-invocation metrics, and CloudTrail entries for ingress changes and actor identity. Notify-only tests should show creation/authorization and no Lambda revoke.
5. CloudTrail S3 delivery and integrity: run `aws cloudtrail validate-logs --trail-arn TRAIL_ARN --start-time UTC_START --end-time UTC_END` after delivery, preserve output, and record `aws cloudtrail get-trail-status --name TRAIL_ARN`. LookupEvents proves management-event capture, not S3 delivery/integrity by itself.
6. SSM Online status, patch scan command output, OS-specific baseline/group associations, patch compliance and maintenance-window settings. Bedrock evidence needs an approved real invocation with guardrail ID/version and its invocation log; cross-Region inference needs explicitly approved profile ARNs in IAM.

## Rollback and recovery

1. Stop new remediation by disabling the project's Security Hub remediation EventBridge rule, then deploy `enable_auto_remediation=false` using a reviewed plan. Existing in-flight invocations must finish; disabling delivery does not cancel them. Remove resource opt-in tags/allowlist entries where appropriate. Keep the legacy SSM rule disabled.
2. Revert the code to the approved commit and use `terraform plan` against the **same** backend/workspace. Inspect every action before an operator applies. Never restore state or run destroy as a routine code rollback.
3. Remediation mutates resources outside Terraform. Restore ingress only from captured pre-change rules after explicit owner approval; never broadly reopen SSH/RDP. Restore bucket settings only after approving their access implications. Password policy and EBS defaults require a separately approved account-level rollback.
4. Restore old patch tags/associations only with an approved maintenance plan. Do not run two overlapping patch workflows. Terminate only the optional test instance by setting its enable flag false and reviewing the planned removal.
5. Preserve audit buckets, CloudTrail and KMS keys. Do not empty log buckets or schedule key deletion for rollback. State recovery requires a protected backend version, exclusive lock, a backup and reconciliation with live resources before further changes.

See [CHANGES.md](CHANGES.md) for the per-file change inventory and local verification results.
