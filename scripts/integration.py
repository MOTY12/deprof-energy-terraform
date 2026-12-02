"""Sandbox-only integration test. Creates isolated fixtures; never attaches a SG.

Requires an explicit account, Region and --execute. No Terraform apply is run.
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import time
import uuid

import boto3


def wait_for(description, check, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(10)
    raise TimeoutError(f"Timed out waiting for {description}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true", help="Authorize temporary sandbox fixtures")
    parser.add_argument("--account-id", required=True, help="Expected sandbox account, checked before writes")
    parser.add_argument("--region", required=True, help="Must match Terraform output region")
    parser.add_argument("--vpc-id", required=True, help="Existing sandbox VPC; no instance is attached")
    parser.add_argument("--prefix", default="deprof")
    parser.add_argument("--expect-remediation", action="store_true", help="Requires deployed AUTO_REMEDIATE=true")
    parser.add_argument("--timeout", type=int, default=1800)
    args = parser.parse_args()
    if not args.execute:
        parser.error("No writes performed. Supply --execute in a dedicated sandbox account.")
    session = boto3.Session(region_name=args.region)
    identity = session.client("sts").get_caller_identity()
    if identity["Account"] != args.account_id:
        raise RuntimeError("Account mismatch; no fixtures created")
    partition = identity["Arn"].split(":")[1]
    ec2, config, sh, sns, sqs, logs, trail, lam, s3 = [session.client(name) for name in
        ("ec2", "config", "securityhub", "sns", "sqs", "logs", "cloudtrail", "lambda", "s3")]
    function = f"{args.prefix}-remediate-findings"
    deployed = lam.get_function_configuration(FunctionName=function)
    env = deployed["Environment"]["Variables"]
    if env["ACCOUNT_ID"] != args.account_id:
        raise RuntimeError("Deployed Lambda account mismatch")
    if (env["AUTO_REMEDIATE"] == "true") != args.expect_remediation:
        raise RuntimeError("Requested test mode does not match deployed Lambda mode")
    run_id = f"{args.prefix}-integration-{uuid.uuid4().hex[:12]}"
    directory = Path("evidence") / run_id
    directory.mkdir(parents=True)
    manifest = {"run_id": run_id, "account": args.account_id, "region": args.region}

    def save():
        (directory / "results.json").write_text(json.dumps(manifest, indent=2, default=str))

    queue_url = subscription = group_id = bucket = finding_id = None
    cleanup_errors = []
    started = datetime.now(timezone.utc)
    product = f"arn:{partition}:securityhub:{args.region}:{args.account_id}:product/{args.account_id}/default"
    try:
        queue_url = sqs.create_queue(QueueName=run_id, Attributes={"SqsManagedSseEnabled": "true", "MessageRetentionPeriod": "3600"})["QueueUrl"]
        manifest["queue_url"] = queue_url
        save()
        queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        topic = env["SNS_TOPIC_ARN"]
        sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
            "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn, "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}]})})
        subscription = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True)["SubscriptionArn"]
        manifest["subscription"] = subscription
        save()
        tags = [{"Key": "IntegrationRun", "Value": run_id}]
        group_id = ec2.create_security_group(GroupName=run_id, Description="Unattached compliance test fixture",
            VpcId=args.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": tags}])["GroupId"]
        manifest["security_group"] = group_id
        save()
        ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])

        def compliance(rule, resource, status):
            paginator = config.get_paginator("get_compliance_details_by_config_rule")
            return any(row["EvaluationResultIdentifier"]["EvaluationResultQualifier"]["ResourceId"] == resource
                       for page in paginator.paginate(ConfigRuleName=rule, ComplianceTypes=[status])
                       for row in page["EvaluationResults"])

        wait_for("Config SG detection", lambda: compliance(f"{args.prefix}-restricted-ssh", group_id, "NON_COMPLIANT"), args.timeout)
        manifest["sg_detection"] = "NON_COMPLIANT"
        # Bucket contains no objects and retains account/default public access protections.
        bucket_name = f"{run_id}-{args.account_id}"
        create = {"Bucket": bucket_name}
        if args.region != "us-east-1":
            create["CreateBucketConfiguration"] = {"LocationConstraint": args.region}
        s3.create_bucket(**create)
        bucket = bucket_name # Cleanup is allowed only after creation succeeds.
        manifest["bucket"] = bucket
        save()
        s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=dict.fromkeys(
            ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"], True))
        s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tags})
        wait_for("custom Config detection", lambda: compliance(f"{args.prefix}-s3-data-protection", bucket, "NON_COMPLIANT"), args.timeout)
        manifest["bucket_detection"] = "NON_COMPLIANT"
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
        s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tags + [{"Key": "DataClassification", "Value": "Internal"}]})
        wait_for("custom Config recovery", lambda: compliance(f"{args.prefix}-s3-data-protection", bucket, "COMPLIANT"), args.timeout)
        manifest["bucket_recovery"] = "COMPLIANT"
        if args.expect_remediation:
            ec2.create_tags(Resources=[group_id], Tags=[{"Key": "DeprofRemediation", "Value": "true"}])
        now = datetime.now(timezone.utc).isoformat()
        finding_id = f"{product}/{run_id}"
        resource = f"arn:{partition}:ec2:{args.region}:{args.account_id}:security-group/{group_id}"
        finding = {"SchemaVersion": "2018-10-08", "Id": finding_id, "ProductArn": product,
            "GeneratorId": run_id, "AwsAccountId": args.account_id, "Region": args.region,
            "Types": ["Software and Configuration Checks/Industry and Regulatory Standards"],
            "CreatedAt": now, "UpdatedAt": now, "Severity": {"Label": "LOW"},
            "Title": run_id, "Description": "Isolated remediation integration fixture",
            "Resources": [{"Type": "AwsEc2SecurityGroup", "Id": resource, "Region": args.region}],
            "Compliance": {"Status": "FAILED", "SecurityControlId": "EC2.13"},
            "RecordState": "ACTIVE", "Workflow": {"Status": "NEW"}}
        imported = sh.batch_import_findings(Findings=[finding])
        if imported["FailedCount"]:
            raise RuntimeError(imported["FailedFindings"])
        manifest["finding_id"] = finding_id
        save()
        # Direct replay tests the deployed Lambda deterministically. The imported
        # finding also exercises normal EventBridge delivery; duplicate runs are safe.
        event = {"detail": {"findings": [finding]}}
        for _ in range(2):
            response = lam.invoke(FunctionName=function, Payload=json.dumps(event).encode())
            payload = json.loads(response["Payload"].read())
            if response.get("FunctionError"):
                raise RuntimeError(payload)
        def finding_notified():
            rows = sh.get_findings(Filters={"Id": [{"Value": finding_id, "Comparison": "EQUALS"}]}).get("Findings", [])
            if rows and rows[0].get("Workflow", {}).get("Status") == "NOTIFIED":
                manifest["finding_workflow"] = rows[0]["Workflow"]
                return True
            return False
        wait_for("Security Hub workflow update", finding_notified, args.timeout)
        rules = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]["IpPermissions"]
        if bool(rules) == args.expect_remediation:
            raise RuntimeError("Unexpected SG mutation result")
        manifest["remediation_mode"] = "verified removal" if args.expect_remediation else "verified notify only"
        def notification():
            messages = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=10).get("Messages", [])
            for message in messages:
                sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])
                if group_id in message["Body"]:
                    manifest["notification"] = json.loads(message["Body"])
                    return True
            return False
        wait_for("SNS delivery", notification, args.timeout)
        def audit():
            expected = "RevokeSecurityGroupIngress" if args.expect_remediation else "AuthorizeSecurityGroupIngress"
            for page in trail.get_paginator("lookup_events").paginate(
                    StartTime=started, LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": expected}]):
                for entry in page["Events"]:
                    event = json.loads(entry["CloudTrailEvent"])
                    if event.get("requestParameters", {}).get("groupId") == group_id and (not args.expect_remediation or
                            function in event.get("userIdentity", {}).get("arn", "")):
                        manifest["audit_event"] = event
                        return True
            return False
        wait_for("CloudTrail management audit event", audit, args.timeout)
        def lambda_log():
            events = logs.filter_log_events(logGroupName=f"/aws/lambda/{function}",
                startTime=int(started.timestamp() * 1000), filterPattern=f'"{group_id}"').get("events", [])
            if events:
                manifest["lambda_logs"] = events
                return True
            return False
        wait_for("Lambda audit log", lambda_log, args.timeout)
        manifest["status"] = "passed"
    finally:
        # Only delete exact identifiers returned by this invocation; no name searches.
        for name, identifier, action in [
            ("finding", finding_id, lambda: sh.batch_update_findings(FindingIdentifiers=[{"Id": finding_id, "ProductArn": product}], RecordState="ARCHIVED")),
            ("subscription", subscription, lambda: sns.unsubscribe(SubscriptionArn=subscription)),
            ("queue", queue_url, lambda: sqs.delete_queue(QueueUrl=queue_url)),
            ("security_group", group_id, lambda: ec2.delete_security_group(GroupId=group_id)),
            ("bucket", bucket, lambda: s3.delete_bucket(Bucket=bucket)),
        ]:
            if identifier:
                try:
                    cleanup_result = action()
                    if isinstance(cleanup_result, dict) and cleanup_result.get("UnprocessedFindings"):
                        raise RuntimeError(cleanup_result["UnprocessedFindings"])
                except Exception as error:
                    cleanup_errors.append(f"{name} {identifier}: {error}")
        manifest.setdefault("status", "failed")
        manifest["cleanup_errors"] = cleanup_errors
        save()
        print(f"Evidence: {directory.resolve()}")
        if cleanup_errors:
            raise RuntimeError("Cleanup needs attention: " + "; ".join(cleanup_errors))


if __name__ == "__main__":
    main()
