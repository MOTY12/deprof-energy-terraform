"""Opt-in, idempotent remediation. Security Hub owns compliance resolution."""
import json
import logging
import os

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)
ec2 = boto3.client("ec2")
s3 = boto3.client("s3")
sns = boto3.client("sns")
securityhub = boto3.client("securityhub")
SNS_TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]
RESTRICTED_PORTS = {int(p) for p in os.environ.get("RESTRICTED_PORTS", "22,3389").split(",") if p}
AUTO_REMEDIATE = os.environ.get("AUTO_REMEDIATE", "false").lower() == "true"
PREFIX = os.environ.get("CUSTOMER_PREFIX", "customer")
ACCOUNT_ID = os.environ.get("ACCOUNT_ID", "")
REGION = os.environ.get("AWS_REGION", "")
BUCKETS = set(filter(None, os.environ.get("REMEDIATION_BUCKET_NAMES", "").split(",")))
CONTROLS = {"EC2.13": "AwsEc2SecurityGroup", "EC2.14": "AwsEc2SecurityGroup", "S3.8": "AwsS3Bucket"}


def _covers_restricted_port(permission):
    if permission.get("IpProtocol") == "-1":
        return True
    return permission.get("IpProtocol") in ("tcp", "udp", "6", "17") and any(
        permission.get("FromPort", 0) <= p <= permission.get("ToPort", 65535) for p in RESTRICTED_PORTS
    )


def _open_ranges(permission):
    rule = {k: permission[k] for k in ("IpProtocol", "FromPort", "ToPort") if k in permission}
    for field, cidr, public in (("IpRanges", "CidrIp", "0.0.0.0/0"), ("Ipv6Ranges", "CidrIpv6", "::/0")):
        ranges = [r for r in permission.get(field, []) if r.get(cidr) == public]
        if ranges:
            rule[field] = ranges
    return rule if "IpRanges" in rule or "Ipv6Ranges" in rule else None


def _offending(group):
    return [rule for p in group.get("IpPermissions", []) if _covers_restricted_port(p)
            for rule in [_open_ranges(p)] if rule]


def remediate_security_group(group_id):
    group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    rules = _offending(group)
    if not rules:
        return "No restricted public ingress remains; awaiting compliance re-evaluation"
    if not AUTO_REMEDIATE or {t["Key"]: t["Value"] for t in group.get("Tags", [])}.get("DeprofRemediation") != "true":
        return "Restricted ingress detected; notify only or resource has not opted in"
    try:
        ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=rules)
    except ClientError as error:
        # Duplicate delivery or another actor may have already removed a rule.
        if error.response["Error"]["Code"] != "InvalidPermission.NotFound":
            raise
    current = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    if _offending(current):
        raise RuntimeError("Restricted public ingress still present after remediation")
    return "Restricted public ingress removed and verified; awaiting compliance re-evaluation"


def remediate_bucket(bucket):
    if not AUTO_REMEDIATE or bucket not in BUCKETS:
        return "Public access finding detected; notify only or bucket not explicitly allowed"
    settings = dict.fromkeys(("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True)
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=settings)
    actual = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    if not all(actual.get(k) for k in settings):
        raise RuntimeError("Bucket public access block verification failed")
    return "Bucket public access block verified; awaiting compliance re-evaluation"


def update_finding(finding, note, failed=False):
    # A successful API call does not prove every aspect of a control is compliant.
    # Never set RESOLVED here, including partial failure and unsupported resources.
    response = securityhub.batch_update_findings(
        FindingIdentifiers=[{"Id": finding["Id"], "ProductArn": finding["ProductArn"]}],
        Workflow={"Status": "NEW" if failed else "NOTIFIED"},
        Note={"Text": note[:512], "UpdatedBy": f"{PREFIX}-remediate-findings"},
    )
    if response.get("UnprocessedFindings"):
        raise RuntimeError(f"Security Hub rejected finding update: {response['UnprocessedFindings']}")


def handler(event, context):
    results, failures, cache = [], [], {}
    for finding in event.get("detail", {}).get("findings", []):
        control = finding.get("Compliance", {}).get("SecurityControlId")
        if (control not in CONTROLS or finding.get("Compliance", {}).get("Status") != "FAILED"
                or finding.get("RecordState") != "ACTIVE"
                or finding.get("Workflow", {}).get("Status") != "NEW"
                or finding.get("AwsAccountId") != ACCOUNT_ID or finding.get("Region") != REGION):
            continue
        messages, failed = [], False
        for resource in finding.get("Resources", []):
            if resource.get("Type") != CONTROLS[control] or resource.get("Region", REGION) != REGION:
                messages.append("Unsupported resource; no change made")
                continue
            key = (resource["Type"], resource.get("Id", ""))
            try:
                if key not in cache:
                    if key[0] == "AwsEc2SecurityGroup":
                        cache[key] = remediate_security_group(key[1].split("/")[-1])
                    else:
                        cache[key] = remediate_bucket(key[1].split(":::")[-1])
                messages.append(f"{key[1]}: {cache[key]}")
            except (ClientError, RuntimeError) as error:
                failed = True
                messages.append(f"Failed on {key[1]}: {error}")
                failures.append(str(error))
        if not messages:
            continue
        note = f"[{PREFIX}] {control}: " + "; ".join(messages)
        results.append(note)
        try:
            update_finding(finding, note, failed)
        except (ClientError, RuntimeError) as error:
            failures.append(str(error))
    if results:
        logger.info("Remediation report: %s", json.dumps(results))
        sns.publish(TopicArn=SNS_TOPIC_ARN, Subject=f"[{PREFIX}] Remediation report"[:100], Message="\n".join(results))
    if failures:
        raise RuntimeError("Remediation or finding update failed: " + "; ".join(failures))
    return {"remediations": results}
