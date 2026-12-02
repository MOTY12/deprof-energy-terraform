# Deprof Energy: Automated Compliance Monitoring and Event Driven Remediation

Terraform for the Crux Limited Cloud Governance deployment for Deprof Energy. Every resource name starts with `deprof`.

## What it deploys

| Area | Resources |
| --- | --- |
| Encryption | AWS KMS key `alias/deprof-compliance` (rotation on) |
| Audit | Multi Region AWS CloudTrail trail with log file validation, encrypted to KMS, streamed to CloudWatch Logs |
| Storage | Private, versioned, encrypted, TLS only S3 buckets for CloudTrail, AWS Config and Service Catalog templates; account level S3 Block Public Access; EBS encryption by default |
| Detection | AWS Config recorder, 15 managed rules (encryption, public access, open ports, IAM password policy, required tags, root MFA, patch compliance) and a custom Lambda rule (`deprof-s3-data-protection`) |
| Findings | AWS Security Hub with AWS Foundational Security Best Practices (CIS v3.0.0 optional); Amazon GuardDuty with optional S3 protection |
| Remediation | AWS Config remediation through AWS Systems Manager Automation documents; Amazon EventBridge rules that start SSM Automation and the `deprof-remediate-findings` Lambda |
| Alerts | KMS encrypted Amazon SNS topic with email subscription; EventBridge alerts for Security Hub, GuardDuty and Config; CloudWatch alarms on security group, IAM policy, S3 policy and root user changes |
| Operations | Patch Manager baselines (Amazon Linux 2023, Windows), maintenance window, State Manager associations (patch scan, SSM Agent update, inventory), EC2 instance profile |
| Provisioning | AWS Service Catalog portfolio with a compliant S3 bucket product and launch role |
| AI governance | Amazon Bedrock Guardrail (content filters, PII masking, denied topic), model invocation logging, least privilege agent execution role |
| Visibility | CloudWatch dashboard `deprof-compliance` |

## Prerequisites

1. Terraform 1.6 or later and AWS credentials with administrator access to the Deprof account.
2. No existing AWS Config recorder or delivery channel in the Region (an account can have only one). Remove or import it first.
3. Security Hub and GuardDuty not already enabled, or import them:
   `terraform import aws_securityhub_account.main <account id>` and `terraform import aws_guardduty_detector.main <detector id>`.
4. Amazon Bedrock model access granted for the models listed in `bedrock_model_ids`.

## Deploy

```bash
cp terraform.tfvars.example terraform.tfvars     # fill in the placeholders
cp backend.tf.example backend.tf                 # optional remote state
terraform init
terraform plan -out deprof.tfplan
terraform apply deprof.tfplan
```

Confirm the SNS subscription email, then attach the `deprof-ec2-ssm-managed` instance profile to each operational EC2 instance and tag it `Patch Group = deprof-operations`.

To run in notify only mode first, set `enable_auto_remediation = false`, apply, review a week of alerts, then set it back to `true`.

## Tests for the evidence pack

Run each test in the Deprof account, then capture the Config, Security Hub, SNS and CloudWatch evidence.

```bash
# 1. Open SSH to the internet: expect Config NON_COMPLIANT, automatic revoke, SNS email
SG=$(aws ec2 create-security-group --group-name deprof-test-open-ssh --description "compliance test" \
  --vpc-id <vpc id> --tag-specifications 'ResourceType=security-group,Tags=[{Key=Project,Value=test},{Key=Owner,Value=crux},{Key=Environment,Value=test},{Key=CostCentre,Value=test}]' \
  --query GroupId --output text)
aws ec2 authorize-security-group-ingress --group-id $SG --protocol tcp --port 22 --cidr 0.0.0.0/0
# wait a few minutes, then:
aws ec2 describe-security-groups --group-ids $SG --query 'SecurityGroups[0].IpPermissions'

# 2. Bucket without versioning or DataClassification tag: expect deprof-s3-data-protection NON_COMPLIANT
aws s3api create-bucket --bucket deprof-test-untagged-$RANDOM --create-bucket-configuration LocationConstraint=eu-west-2

# 3. Change an IAM policy: expect the deprof-iam-policy-changes alarm and SNS email
# 4. Invoke the agent with a denied topic: expect the Guardrail to block it and the call to appear in
#    /aws/bedrock/deprof-model-invocations
```

Delete the test resources afterwards.

## Notes

* Remediation is scoped: the Lambda revokes only the internet facing rules on restricted ports and leaves other rules in place.
* Agents that use cross Region inference profiles need the inference profile ARNs added to the agent role policy in `bedrock.tf`.
* GuardDuty S3 protection, Security Hub checks and Config evaluations are the main running costs.
