# Pre-deployment improvements — 2026-12-02

No Terraform apply, destroy, state migration/removal, live AWS plan or resource
mutation was performed. The existing Lambda Python code and its 20 regression
tests are unchanged. Automatic remediation remains false by default. All new
checks use local static analysis or plan-only mocked providers.

## Modified files and why

- `providers.tf`: require the expected account through the provider allowlist and a caller-identity postcondition, preventing credentials for another account from planning/deploying.
- `variables.tf`: add validated account, dedicated VPC, exact approved package bucket, legacy endpoint, Budget and singleton opt-in inputs. Retain external-subnet overrides; new VPC connectivity no longer needs an external subnet/CIDR input.
- `versions.tf`: require Terraform 1.11+, because plan-phase mock overrides were introduced in 1.11; native S3 locking remains supported.
- `terraform.tfvars.example`: explicit account placeholder, safe singleton defaults, optional Budget and managed/external network examples.
- `backend.tf.example`: add backend-specific account allowlist and KMS output guidance. Backend authentication precedes provider validation.
- `ec2_test.tf`: default the optional instance to the dedicated private subnet; preserve an explicitly configured existing subnet, its SG address and HTTPS CIDRs. Preserve IMDSv2, encryption, no public IP/ingress/key, SSM role and patch group. Wait for endpoints and package IAM permissions before launch.
- `s3.tf`: make account-level public blocking and EBS defaults opt-in with destruction guards; retain existing bucket/companion addresses while correcting static for_each associations; use SSE-KMS for new audit-bucket writes; add private server access logging and a non-expiring template lifecycle that aborts abandoned multipart uploads.
- `bedrock.tf`: make only the account/Region invocation logging singleton opt-in and destruction-protected. Existing Guardrail, roles and log group remain. No existing logging configuration is silently overwritten on a new deployment.
- `config.tf`: explicitly select the KMS key for delivery and grant the recorder role the two necessary key actions.
- `kms.tf`: authorize project flow-log encryption contexts and documented account/Region-scoped Config service delivery. Retain existing CloudTrail, SNS/Events and Lambda encryption grants.
- `lambda.tf`: add per-function encrypted DLQ targets, active tracing, minimal trace writers and deployment dependencies on delivery permissions. Preserve function addresses, runtime, packages and remediation concurrency/opt-in behavior.
- `eventbridge.tf`: add a separate transport-failure DLQ and bounded delivery retry policy to the existing remediation target. Preserve all rule/target addresses and the disabled legacy SSM route.
- `outputs.tf`: expose the dedicated network IDs, failure queue ARNs and configured Budget names.
- `tests/safety.tftest.hcl`: preserve all three original tests; add five plan-only cases for private connectivity, exact package buckets, singleton defaults/opt-in, wrong account and Budget/DLQ behavior. Generate mocked computed values during plan so no mock apply is needed.
- `.github/workflows/validate.yml`: test both Terraform roots with 1.11.4, preserve all Python checks, retain raw unsuppressed Checkov output, then enforce exact documented exceptions. No AWS credentials, apply or live integration testing.
- `.gitignore`: cover per-root local tfvars, generated backend HCL and local raw Checkov reports.
- `README.md`: update deployment prerequisites/account guards, existing-state migration/handoff, standalone backend bootstrap, endpoint/package routing, Budgets/costs, async failure investigation/replay, current testing and security-review procedures. Existing rollback/evidence guidance is retained and updated.
- `CHANGES.md`: current per-file inventory, verification results and remaining deployment limitations.

## Added files and why

- `network.tf`: isolated DNS-enabled VPC/private subnet/route association; SSM, ssmmessages and Logs interface endpoints; closed default/endpoint security groups; read-only exact S3 repository endpoint/IAM; encrypted all-traffic VPC flow logs. No IGW, NAT or public/default route.
- `budgets.tf`: optional named monthly USD budgets with configurable actual and forecast thresholds, email recipients and cost filters.
- `migrations.tf`: move the three previously unconditional account settings to their `[0]` addresses without recreation when opted in. Destruction guards block accidental resets; handoff requires explicit state administration.
- `failure_handling.tf`: encrypted 14-day queues for Lambda execution and EventBridge delivery failures; TLS/source-scoped queue policies; per-role send permissions; explicit retry windows and backlog/error/throttle/drop/delivery alarms.
- `bootstrap/main.tf`: separate, account-guarded Terraform root with protected versioned SSE-KMS state storage, exact-role/TLS bucket boundaries, safe multipart lifecycle, native-locking consumer configuration output and minimal routine state/lock IAM output.
- `bootstrap/access_logging.tf`: private encrypted/versioned state access-log sink, source/account-scoped delivery policy, retention and server access logging on the state bucket. Prevent recursive logging of the sink itself.
- `bootstrap/.terraform.lock.hcl`: independently lock the bootstrap's AWS-only provider dependencies/checksums.
- `bootstrap/terraform.tfvars.example`: separate account/bucket/admin-role inputs, with no credentials.
- `bootstrap/tests/backend.tftest.hcl`: two plan-only tests for encryption/versioning/public blocking/native locking and wrong-account rejection.
- `scripts/check_security.py`: fail-closed Checkov report gate with exact check/file/resource matches, meaningful rationale/control fields and expiry. Reject parsing/skipping/truncation errors and unreviewed findings.
- `tests/test_security_gate.py`: five tests showing exact matching and rejection of new resources, expired/wildcard exceptions, scanner errors/skips and incomplete reports.
- `security/checkov-exceptions.json`: exact exceptions with technical reasons, compensating controls and re-review date (2027-03-02). No global/inline Checkov suppressions.
- `security/REVIEW.md`: individual disposition of every original 35 findings and context for new backend/logging resources. Raw findings remain visible.

## Terraform formatting and initialization

Formatting and initialization passed for both roots. The root used the pinned
registry providers; bootstrap reused those providers and has its own AWS-only
lockfile. Terraform needed permission to run local provider processes/network
access outside the restricted sandbox; no AWS infrastructure was created.

## Terraform validation and mock tests

Both roots validate. All 8 root plan-only tests and both bootstrap plan-only tests
pass. The three original root tests remain. No test uses command=apply.
Validation used installed Terraform 1.17.2; CI is pinned to 1.11.4, the supported
minimum series for plan-phase overrides. A credentialed live plan is still an
operator prerequisite and was not run.

## Python tests

All 25 tests pass: the original 20 Lambda regressions plus five security-gate
checks. Python compilation passes. Local checks use the isolated existing Python
3.9 validation environment because the host's experimental Python 3.15 cannot
build all pinned Checkov dependencies; Lambda and CI use Python 3.12.

## Checkov and the original 35 findings

The combined root/bootstrap scan reports **483 passed, 25 raw failed, 0 skipped,
0 parsing errors** with Checkov 3.2.495. The exact-exception gate passes with
**25 documented exceptions and 0 unreviewed failures**. This does not mean all
raw checks passed. [security/REVIEW.md](security/REVIEW.md) accounts for all 35
original findings. The remaining exceptions cover KMS key-policy semantics,
pre-stack template inspection, Lambdas outside VPCs/without code signing,
single-account GuardDuty, no unused S3 event consumers, SSE-S3 for compatible
log/template storage and no cross-Region replication.

## Remaining deployment blockers and limitations

- Supply the actual expected account, deployment credentials, confirmed alert
  recipients, approved Budget recipients/limits, backend admin roles and model
  IDs. Do not reuse example account IDs or grant broad admin rights to routine
  state-access roles.
- Existing states owning the three singleton settings must explicitly opt in
  before the upgrade plan or make a deliberate state handoff. Destruction guards
  intentionally block accidental reset. Existing instances keep their subnet
  override unless replacement is approved.
- A live plan/service compatibility check, SSM Online status, AL2023 patch Scan,
  direct email/Budget forecast delivery, Config/CloudTrail KMS delivery, endpoint
  connectivity and controlled async DLQ/alert tests require an approved sandbox
  deployment. None were run against AWS.
- Code signing and regional disaster recovery are residual design risks with
  documented exceptions, not implemented controls. Organization-level GuardDuty
  belongs to the organization administrator. Review exceptions by 2027-03-02.
- The new network is single-AZ and has three billable interface endpoints even
  with no EC2 test instance. It does not provide public Windows Update or arbitrary
  CDN access. Outside eu-west-2, explicitly verify/provide exact AWS patch bucket
  names; third-party repository content requires separate approval.
- Budgets are delayed notifications, not spending caps; forecasts need history.
  Access-log sinks retain 365 days, audit retention remains unchanged and state
  versions never expire automatically. Existing stored objects are not re-encrypted
  by a default-encryption change. State recovery still needs protected backups and
  a tested operator procedure.
