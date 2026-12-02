"""Custom AWS Config rule.

An S3 bucket is COMPLIANT when versioning is enabled and the bucket carries
the data classification tag named in REQUIRED_TAG.
"""

import json
import os

import boto3
from botocore.exceptions import ClientError

config = boto3.client("config")
s3 = boto3.client("s3")

REQUIRED_TAG = os.environ.get("REQUIRED_TAG", "DataClassification")


def _bucket_tags(bucket):
    try:
        tag_set = s3.get_bucket_tagging(Bucket=bucket)["TagSet"]
    except ClientError as error:
        if error.response["Error"]["Code"] == "NoSuchTagSet":
            return {}
        raise
    return {tag["Key"]: tag["Value"] for tag in tag_set}


def evaluate(item):
    if item.get("configurationItemStatus") in ("ResourceDeleted", "ResourceDeletedNotRecorded", "ResourceNotRecorded"):
        return "NOT_APPLICABLE", "Bucket deleted"

    bucket = item.get("resourceName") or item["resourceId"]
    problems = []

    versioning = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    if versioning != "Enabled":
        problems.append("versioning is not enabled")

    if REQUIRED_TAG not in _bucket_tags(bucket):
        problems.append(f"tag {REQUIRED_TAG} is missing")

    if problems:
        return "NON_COMPLIANT", "; ".join(problems)
    return "COMPLIANT", "Versioning enabled and data classification tag present"


def handler(event, context):
    invoking_event = json.loads(event["invokingEvent"])
    item = invoking_event.get("configurationItem")
    if invoking_event.get("messageType") == "OversizedConfigurationItemChangeNotification":
        summary = invoking_event["configurationItemSummary"]
        history = config.get_resource_config_history(
            resourceType=summary["resourceType"], resourceId=summary["resourceId"],
            laterTime=summary["configurationItemCaptureTime"], limit=1,
            chronologicalOrder="Reverse",
        )["configurationItems"]
        if not history:
            raise RuntimeError("Oversized configuration item history is unavailable")
        item = history[0]
        if str(item.get("configurationStateId")) != str(summary["configurationStateId"]):
            raise RuntimeError("History does not match the notified configuration state")

    if not item or item.get("resourceType") != "AWS::S3::Bucket":
        return

    if event.get("eventLeftScope"):
        compliance, annotation = "NOT_APPLICABLE", "Resource left rule scope"
    else:
        compliance, annotation = evaluate(item)

    response = config.put_evaluations(
        Evaluations=[
            {
                "ComplianceResourceType": item["resourceType"],
                "ComplianceResourceId": item["resourceId"],
                "ComplianceType": compliance,
                "Annotation": annotation[:255],
                "OrderingTimestamp": item["configurationItemCaptureTime"],
            }
        ],
        ResultToken=event["resultToken"],
    )

    if response.get("FailedEvaluations"):
        raise RuntimeError("AWS Config rejected evaluations")
