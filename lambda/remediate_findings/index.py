"""Remediates failed AWS Security Hub findings delivered by Amazon EventBridge.

Security groups (EC2.13, EC2.14, EC2.18, EC2.19): revokes only the ingress
rules that open a restricted port (or all traffic) to 0.0.0.0/0 or ::/0.
S3 buckets (S3.8): turns on all four S3 Block Public Access settings.

Every action is reported to the SNS alert topic and the finding is moved to
RESOLVED (or NOTIFIED when AUTO_REMEDIATE is false).
"""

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
AUTO_REMEDIATE = os.environ.get("AUTO_REMEDIATE", "true").lower() == "true"
PREFIX = os.environ.get("CUSTOMER_PREFIX", "customer").upper()
OPEN_V4 = "0.0.0.0/0"
OPEN_V6 = "::/0"


def _covers_restricted_port(permission):
    protocol = permission.get("IpProtocol")
    if protocol == "-1":
        return True
    if protocol not in ("tcp", "udp", "6", "17"):
        return False
    from_port = permission.get("FromPort", 0)
    to_port = permission.get("ToPort", 65535)
    return any(from_port <= port <= to_port for port in RESTRICTED_PORTS)


def _open_ranges(permission):
    """Return a copy of the permission holding only its internet facing ranges."""
    v4 = [r for r in permission.get("IpRanges", []) if r.get("CidrIp") == OPEN_V4]
    v6 = [r for r in permission.get("Ipv6Ranges", []) if r.get("CidrIpv6") == OPEN_V6]
    if not v4 and not v6:
        return None
    offending = {"IpProtocol": permission["IpProtocol"], "IpRanges": v4, "Ipv6Ranges": v6}
    if "FromPort" in permission:
        offending["FromPort"] = permission["FromPort"]
    if "ToPort" in permission:
        offending["ToPort"] = permission["ToPort"]
    return offending


def remediate_security_group(group_id):
    group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    offending = []
    for permission in group.get("IpPermissions", []):
        if _covers_restricted_port(permission):
            rule = _open_ranges(permission)
            if rule:
                offending.append(rule)

    if not offending:
        return f"Security group {group_id}: no internet facing restricted ports found"

    described = ", ".join(
        f"{r['IpProtocol']} {r.get('FromPort', 'all')}-{r.get('ToPort', 'all')}" for r in offending
    )
    if not AUTO_REMEDIATE:
        return f"Security group {group_id}: open rules found ({described}); notify only mode, no change made"

    ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=offending)
    return f"Security group {group_id}: revoked internet facing ingress ({described})"


def remediate_bucket(bucket_name):
    if not AUTO_REMEDIATE:
        return f"S3 bucket {bucket_name}: public access not fully blocked; notify only mode, no change made"
    s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    return f"S3 bucket {bucket_name}: S3 Block Public Access enabled"


def handle_resource(resource):
    resource_type = resource.get("Type")
    resource_id = resource.get("Id", "")
    if resource_type == "AwsEc2SecurityGroup":
        return remediate_security_group(resource_id.split("/")[-1])
    if resource_type == "AwsS3Bucket":
        return remediate_bucket(resource_id.split(":::")[-1])
    return None


def update_finding(finding, note):
    status = "RESOLVED" if AUTO_REMEDIATE else "NOTIFIED"
    try:
        securityhub.batch_update_findings(
            FindingIdentifiers=[{"Id": finding["Id"], "ProductArn": finding["ProductArn"]}],
            Workflow={"Status": status},
            Note={"Text": note[:512], "UpdatedBy": f"{PREFIX.lower()}-remediate-findings"},
        )
    except ClientError as error:
        logger.warning("Could not update finding %s: %s", finding.get("Id"), error)


def handler(event, context):
    logger.info("Event: %s", json.dumps(event))
    results = []

    for finding in event.get("detail", {}).get("findings", []):
        control = finding.get("Compliance", {}).get("SecurityControlId", "unknown")
        for resource in finding.get("Resources", []):
            try:
                outcome = handle_resource(resource)
            except ClientError as error:
                outcome = f"Failed on {resource.get('Id')}: {error}"
                logger.error(outcome)
            if outcome:
                message = f"[{PREFIX}] Control {control}. {outcome}"
                results.append(message)
                update_finding(finding, message)

    if results:
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=f"[{PREFIX}] Automated remediation report",
            Message="\n".join(results),
        )

    return {"remediations": results}
