import copy
from datetime import date
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("gate", Path(__file__).resolve().parents[1] / "scripts/check_security.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class SecurityGateTests(unittest.TestCase):
    def setUp(self):
        self.finding = {"check_id": "CKV_AWS_117", "file_path": "/lambda.tf", "resource": "aws_lambda_function.remediate_findings"}
        self.report = {"summary": {"parsing_errors": 0, "skipped": 0, "failed": 1, "passed": 10}, "results": {"failed_checks": [self.finding]}}
        self.exceptions = {"exceptions": [{**self.finding, "review_by": "2027-03-02", "reason": "This integration calls public AWS APIs and handles no application VPC traffic.", "compensating_controls": "IAM limits changes to explicitly tagged resources and logs all remediation outcomes."}]}

    def classify(self):
        return gate.classify(self.report, self.exceptions, date(2026, 12, 2))

    def test_exact_scoped_exception(self):
        self.assertEqual(len(self.classify()[0]), 1)
        self.assertEqual(self.classify()[1], [])

    def test_same_check_on_new_resource_is_rejected(self):
        self.report["results"]["failed_checks"][0] = {**self.finding, "resource": "aws_lambda_function.other"}
        self.assertEqual(len(self.classify()[1]), 1)

    def test_parser_errors_or_skips_fail_closed(self):
        for field in ("parsing_errors", "skipped"):
            with self.subTest(field=field):
                self.report["summary"][field] = 1
                with self.assertRaises(ValueError):
                    self.classify()
                self.report["summary"][field] = 0

    def test_expired_or_wildcard_exceptions_fail(self):
        for changes in [{"review_by": "2026-12-01"}, {"resource": "*"}]:
            original = copy.deepcopy(self.exceptions)
            self.exceptions["exceptions"][0].update(changes)
            with self.assertRaises(ValueError):
                self.classify()
            self.exceptions = original

    def test_empty_or_truncated_scan_fails_closed(self):
        for report in [{}, {"summary": {}, "results": {}}, {**self.report, "summary": {**self.report["summary"], "failed": 0}}]:
            with self.assertRaises(ValueError):
                gate.classify(report, self.exceptions)
