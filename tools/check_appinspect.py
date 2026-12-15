#!/usr/bin/env python3
"""Fail when a Splunk AppInspect JSON report contains errors or failures."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any


# Combined tags in 4.4.0 produce 251 distinct checks, including skips.
MIN_CLOUD_CHECKS = 251
BAD_RESULTS = frozenset(("error", "failure", "future_failure"))
# splunk_appinspect.reporter.STATUS_TYPES for the version pinned in ci.yml (4.4.0).
KNOWN_RESULTS = frozenset(
    ("success", "warning", "not_applicable", "skipped", *BAD_RESULTS)
)


def _bad_results(value: Any, location: str = "report") -> list[str]:
    """Return paths for every check/message whose result is failure or error."""
    found: list[str] = []
    if isinstance(value, dict):
        result = value.get("result")
        if isinstance(result, str) and result.casefold() in BAD_RESULTS:
            found.append(f"{location}: {result}")
        for key in BAD_RESULTS:
            count = value.get(key)
            if isinstance(count, (int, float)) and count > 0:
                found.append(f"{location}.{key}: {count}")
        for key, child in value.items():
            found.extend(_bad_results(child, f"{location}.{key}"))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            found.extend(_bad_results(child, f"{location}[{index}]"))
    return found


def _warning_failures(reports: list[dict]) -> list[str]:
    """Reject partial Cloud scans and changes to reviewed warning details."""
    if len(reports) != 1 or not isinstance(reports[0], dict):
        return ["expected one Atlas inspection"]
    app = reports[0]
    params = app.get("run_parameters", {})
    if (
        app.get("app_package_id") != "splunk_adm"
        or params.get("appinspect_version") != "4.4.0"
        or set(params.get("included_tags", []))
        != {"cloud", "private_victoria", "private_classic"}
        or params.get("excluded_tags") != []
        or params.get("checks") != []
    ):
        return ["expected full Atlas Cloud precert tag selection and pinned AppInspect"]
    policy = Path(__file__).with_name("appinspect-warnings.json")
    approved = json.loads(policy.read_text(encoding="utf-8"))
    seen = set()
    failures = []
    for group in app["groups"]:
        for check in group["checks"]:
            name = check.get("name")
            result = check.get("result")
            messages = check.get("messages", [])
            if not name or result not in KNOWN_RESULTS:
                raise ValueError("missing AppInspect check name or valid result")
            if name in seen:
                failures.append(f"duplicate AppInspect check: {name}")
            seen.add(name)
            if name in approved and result == "skipped":
                failures.append(f"reviewed check skipped: {name}")
            warnings = [
                message for message in messages if message.get("result") == "warning"
            ]
            if result == "warning" and not warnings:
                failures.append(f"missing warning details: {name}")
            remaining = list(approved.get(name, []))
            for message in warnings:
                # Line offsets move with documentation and formatting. The path,
                # literal, SDK version, operation and occurrence count must match.
                text = re.sub(
                    r" Line Number: [0-9]+$|:[0-9]+(?= File:)", "", message["message"]
                )
                if text not in remaining:
                    failures.append(f"unreviewed or truncated warning: {name}")
                else:
                    remaining.remove(text)
    if len(seen) < MIN_CLOUD_CHECKS:
        failures.append("incomplete AppInspect Cloud report")
    failures.extend(
        f"missing reviewed check: {name}" for name in sorted(approved.keys() - seen)
    )
    return failures


def check_report(path: Path, *, enforce_policy: bool = False) -> list[str]:
    """Validate *path* and return human-readable failing result locations."""
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"unable to read AppInspect JSON report {path}: {exc}"
        ) from exc
    if not isinstance(report, (dict, list)):
        raise ValueError("AppInspect JSON report must contain an object or array")
    reports = report.get("reports") if isinstance(report, dict) else report
    if not isinstance(reports, list) or not reports:
        raise ValueError("AppInspect JSON report contains no reports")
    checks = [
        check
        for item in reports
        if isinstance(item, dict)
        for group in item.get("groups", [])
        if isinstance(group, dict)
        for check in group.get("checks", [])
        if isinstance(check, dict)
    ]
    if not checks:
        raise ValueError("AppInspect JSON report contains no checks")
    results = [check.get("result") for check in checks]
    results.extend(
        message.get("result")
        for check in checks
        for message in check.get("messages", [])
        if isinstance(message, dict)
    )
    unknown = sorted(
        result
        for result in results
        if isinstance(result, str) and result.casefold() not in KNOWN_RESULTS
    )
    if unknown:
        raise ValueError(
            f"AppInspect JSON report contains unknown result: {unknown[0]}"
        )
    if not any(isinstance(result, str) for result in results):
        raise ValueError("AppInspect JSON report contains no check results")
    failures = _bad_results(report)
    if enforce_policy:
        failures.extend(_warning_failures(reports))
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--enforce-policy", action="store_true")
    args = parser.parse_args()
    try:
        failures = check_report(args.report, enforce_policy=args.enforce_policy)
    except ValueError as exc:
        parser.error(str(exc))
    if failures:
        print("AppInspect report failed validation:")
        print("\n".join(f"- {failure}" for failure in failures))
        return 1
    print(f"AppInspect report passed: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
