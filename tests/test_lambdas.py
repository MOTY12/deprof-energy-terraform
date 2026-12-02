"""Offline AWS-boundary regression tests: no AWS credentials or network required."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch
from botocore.exceptions import ClientError

os.environ.update(SNS_TOPIC_ARN="arn:aws:sns:eu-west-2:123456789012:test", AWS_DEFAULT_REGION="eu-west-2",
                  AWS_REGION="eu-west-2", ACCOUNT_ID="123456789012", AWS_EC2_METADATA_DISABLED="true")
ROOT = Path(__file__).resolve().parents[1]


def load(name, directory):
    spec = importlib.util.spec_from_file_location(name, ROOT / "lambda" / directory / "index.py")
    module = importlib.util.module_from_spec(spec)
    with patch("boto3.client", side_effect=lambda *a, **k: MagicMock()):
        spec.loader.exec_module(module)
    return module


class RemediationTests(unittest.TestCase):
    def setUp(self):
        self.m = load("remediation", "remediate_findings")
        self.m.AUTO_REMEDIATE = True
        self.finding = {
            "Id": "finding", "ProductArn": "product", "AwsAccountId": "123456789012", "Region": "eu-west-2",
            "Compliance": {"Status": "FAILED", "SecurityControlId": "EC2.13"}, "RecordState": "ACTIVE",
            "Workflow": {"Status": "NEW"},
            "Resources": [{"Type": "AwsEc2SecurityGroup", "Id": "arn:aws:ec2:eu-west-2:123456789012:security-group/sg-test"}],
        }
        self.rule = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                     "IpRanges": [{"CidrIp": "0.0.0.0/0"}, {"CidrIp": "10.0.0.0/8"}],
                     "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}
        self.group = {"Tags": [{"Key": "DeprofRemediation", "Value": "true"}], "IpPermissions": [self.rule]}
        self.m.ec2.describe_security_groups.side_effect = [
            {"SecurityGroups": [self.group]}, {"SecurityGroups": [{"IpPermissions": []}]}]
        self.m.securityhub.batch_update_findings.return_value = {"UnprocessedFindings": []}

    def run_event(self, findings=None):
        return self.m.handler({"detail": {"findings": findings or [self.finding]}}, None)

    def test_default_is_notify_only(self):
        self.assertFalse(load("default", "remediate_findings").AUTO_REMEDIATE)

    def test_only_public_ranges_removed_and_never_resolved(self):
        self.run_event()
        rule = self.m.ec2.revoke_security_group_ingress.call_args.kwargs["IpPermissions"][0]
        self.assertEqual(rule["IpRanges"], [{"CidrIp": "0.0.0.0/0"}])
        self.assertEqual(rule["Ipv6Ranges"], [{"CidrIpv6": "::/0"}])
        self.assertEqual(self.m.securityhub.batch_update_findings.call_args.kwargs["Workflow"], {"Status": "NOTIFIED"})
        self.m.sns.publish.assert_called_once()

    def test_failure_stays_new_and_is_retried(self):
        self.m.ec2.revoke_security_group_ingress.side_effect = RuntimeError("denied")
        with self.assertRaises(RuntimeError):
            self.run_event()
        self.assertEqual(self.m.securityhub.batch_update_findings.call_args.kwargs["Workflow"], {"Status": "NEW"})
        self.m.sns.publish.assert_called_once()

    def test_duplicate_resources_mutate_once(self):
        self.run_event([self.finding, copy.deepcopy(self.finding)])
        self.m.ec2.revoke_security_group_ingress.assert_called_once()

    def test_partial_failure_updates_finding_once(self):
        self.finding["Resources"].append({"Type": "AwsEc2SecurityGroup", "Id": "sg-other"})
        self.m.ec2.describe_security_groups.side_effect = [
            {"SecurityGroups": [self.group]}, {"SecurityGroups": [{"IpPermissions": []}]}, RuntimeError("denied")]
        with self.assertRaises(RuntimeError):
            self.run_event()
        self.m.securityhub.batch_update_findings.assert_called_once()
        self.assertEqual(self.m.securityhub.batch_update_findings.call_args.kwargs["Workflow"], {"Status": "NEW"})

    def test_notify_only_and_missing_tag_do_not_mutate(self):
        for automatic, tags in [(False, self.group["Tags"]), (True, [])]:
            with self.subTest(automatic=automatic):
                self.m.AUTO_REMEDIATE = automatic
                self.m.ec2.describe_security_groups.side_effect = None
                self.m.ec2.describe_security_groups.return_value = {"SecurityGroups": [{**self.group, "Tags": tags}]}
                self.run_event()
        self.m.ec2.revoke_security_group_ingress.assert_not_called()

    def test_partial_securityhub_error_is_not_silenced(self):
        self.m.securityhub.batch_update_findings.return_value = {"UnprocessedFindings": [{"ErrorCode": "Denied"}]}
        with self.assertRaises(RuntimeError):
            self.run_event()

    def test_control_account_region_and_workflow_are_checked(self):
        for field, value in [("AwsAccountId", "other"), ("Region", "us-east-1"), ("Workflow", {"Status": "RESOLVED"}),
                             ("Compliance", {"Status": "FAILED", "SecurityControlId": "EC2.18"})]:
            f = {**self.finding, field: value}
            self.run_event([f])
        self.m.ec2.describe_security_groups.assert_not_called()

    def test_bucket_requires_allowlist_and_verification(self):
        self.m.remediate_bucket("test")
        self.m.s3.put_public_access_block.assert_not_called()
        self.m.BUCKETS = {"test"}
        self.m.s3.get_public_access_block.return_value = {"PublicAccessBlockConfiguration": {}}
        with self.assertRaises(RuntimeError):
            self.m.remediate_bucket("test")

    def test_duplicate_delivery_rechecks_current_state(self):
        self.run_event()
        self.m.ec2.describe_security_groups.side_effect = None
        self.m.ec2.describe_security_groups.return_value = {"SecurityGroups": [{"IpPermissions": []}]}
        self.run_event()
        self.m.ec2.revoke_security_group_ingress.assert_called_once()

    def test_already_removed_permission_requires_verification(self):
        self.m.ec2.revoke_security_group_ingress.side_effect = ClientError(
            {"Error": {"Code": "InvalidPermission.NotFound", "Message": "already removed"}}, "RevokeSecurityGroupIngress")
        self.run_event()
        self.m.ec2.describe_security_groups.assert_called()

    def test_failed_postcondition_is_retried(self):
        self.m.ec2.describe_security_groups.side_effect = None
        self.m.ec2.describe_security_groups.return_value = {"SecurityGroups": [self.group]}
        with self.assertRaises(RuntimeError):
            self.run_event()
        self.assertEqual(self.m.securityhub.batch_update_findings.call_args.kwargs["Workflow"], {"Status": "NEW"})

    def test_bucket_success_is_verified(self):
        self.m.BUCKETS = {"test"}
        self.m.s3.get_public_access_block.return_value = {"PublicAccessBlockConfiguration": dict.fromkeys(
            ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"], True)}
        self.assertIn("verified", self.m.remediate_bucket("test"))
        self.m.s3.put_public_access_block.assert_called_once()

    def test_sns_failure_propagates(self):
        self.m.sns.publish.side_effect = RuntimeError("notification failed")
        with self.assertRaises(RuntimeError):
            self.run_event()

    def test_unsupported_resources_never_resolve(self):
        self.finding["Resources"] = [{"Type": "AwsEc2Instance", "Id": "i-other"}]
        self.run_event()
        self.m.ec2.describe_security_groups.assert_not_called()
        self.assertEqual(self.m.securityhub.batch_update_findings.call_args.kwargs["Workflow"], {"Status": "NOTIFIED"})


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.m = load("config_rule", "config_rule_s3_data_protection")
        self.item = {"resourceType": "AWS::S3::Bucket", "resourceId": "bucket", "resourceName": "bucket",
                     "configurationItemCaptureTime": "2026-12-02T00:00:00Z", "configurationStateId": "42"}
        self.m.config.put_evaluations.return_value = {}
        self.m.s3.get_bucket_versioning.return_value = {"Status": "Enabled"}
        self.m.s3.get_bucket_tagging.return_value = {"TagSet": [{"Key": "DataClassification", "Value": "Internal"}]}

    def event(self, invoking, **kwargs):
        return {"invokingEvent": json.dumps(invoking), "resultToken": "token", **kwargs}

    def test_regular_compliance(self):
        self.m.handler(self.event({"configurationItem": self.item}), None)
        result = self.m.config.put_evaluations.call_args.kwargs["Evaluations"][0]
        self.assertEqual(result["ComplianceType"], "COMPLIANT")

    def test_oversized_fetches_exact_history(self):
        self.m.config.get_resource_config_history.return_value = {"configurationItems": [self.item]}
        self.m.handler(self.event({"messageType": "OversizedConfigurationItemChangeNotification", "configurationItemSummary": self.item}), None)
        self.m.config.get_resource_config_history.assert_called_once_with(
            resourceType="AWS::S3::Bucket", resourceId="bucket", laterTime=self.item["configurationItemCaptureTime"],
            limit=1, chronologicalOrder="Reverse")

    def test_missing_or_wrong_history_fails(self):
        for history in [[], [{**self.item, "configurationStateId": "41"}]]:
            self.m.config.get_resource_config_history.return_value = {"configurationItems": history}
            with self.assertRaises(RuntimeError):
                self.m.handler(self.event({"messageType": "OversizedConfigurationItemChangeNotification", "configurationItemSummary": self.item}), None)
        self.m.config.put_evaluations.assert_not_called()

    def test_deleted_and_left_scope_skip_s3(self):
        self.m.handler(self.event({"configurationItem": {**self.item, "configurationItemStatus": "ResourceDeleted"}}), None)
        self.m.handler(self.event({"configurationItem": self.item}, eventLeftScope=True), None)
        self.m.s3.get_bucket_versioning.assert_not_called()

    def test_noncompliance_and_failed_evaluations(self):
        self.m.s3.get_bucket_versioning.return_value = {}
        self.assertEqual(self.m.evaluate(self.item)[0], "NON_COMPLIANT")
        self.m.config.put_evaluations.return_value = {"FailedEvaluations": [self.item]}
        with self.assertRaises(RuntimeError):
            self.m.handler(self.event({"configurationItem": self.item}), None)


if __name__ == "__main__":
    unittest.main()
