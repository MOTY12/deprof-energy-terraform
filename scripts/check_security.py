"""Fail closed on parser errors and findings without an exact, current exception.

The raw Checkov report remains unchanged. No check IDs are globally skipped.
"""
import argparse
from datetime import date
import json
from pathlib import Path


def classify(report, exceptions, today=None):
    today = today or date.today()
    if not isinstance(report, dict) or not isinstance(report.get("results"), dict):
        raise ValueError("Expected a complete Terraform Checkov JSON report")
    summary = report.get("summary", {})
    if summary.get("parsing_errors") != 0 or summary.get("skipped") != 0:
        raise ValueError("Parsing errors or skipped checks require investigation")
    findings = report["results"].get("failed_checks")
    if not isinstance(findings, list) or summary.get("failed") != len(findings) or summary.get("passed", 0) < 1:
        raise ValueError("Incomplete or inconsistent security scan")
    documented = {}
    for entry in exceptions["exceptions"]:
        key = (entry["check_id"], entry["file_path"], entry["resource"])
        if key in documented or any("*" in part for part in key):
            raise ValueError("Exceptions must be unique exact check/file/resource matches")
        if date.fromisoformat(entry["review_by"]) < today:
            raise ValueError(f"Exception review expired: {key}")
        if len(entry["reason"]) < 40 or len(entry["compensating_controls"]) < 40:
            raise ValueError(f"Exception needs rationale and compensating controls: {key}")
        documented[key] = entry
    unreviewed, accepted = [], []
    for finding in findings:
        key = (finding["check_id"], finding["file_path"], finding["resource"])
        (accepted if key in documented else unreviewed).append(key)
    return accepted, unreviewed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("exceptions", type=Path)
    args = parser.parse_args()
    try:
        accepted, unreviewed = classify(json.loads(args.report.read_text()), json.loads(args.exceptions.read_text()))
    except (ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Security gate error: {error}\n")
    print(f"Documented exact exceptions: {len(accepted)}; unreviewed failures: {len(unreviewed)}")
    for finding in unreviewed:
        print("UNREVIEWED", *finding)
    if unreviewed:
        parser.exit(1)


if __name__ == "__main__":
    main()
