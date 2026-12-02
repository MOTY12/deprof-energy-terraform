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
    if item.get("configurationItemStatus") in ("ResourceDeleted", "ResourceDeletedNotRecorded"):
        return "NOT_APPLICABLE", "Bucket deleted"

    bucket = item["resourceName"]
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
    item = invoking_event.get("configurationItem") or invoking_event.get("configurationItemSummary")

    if not item or item.get("resourceType") != "AWS::S3::Bucket":
        return

    compliance, annotation = evaluate(item)

    config.put_evaluations(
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
