"""JUnit XML export for CI test-report integration."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any

from argus.models import counts_toward_failure

_SEV_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "unknown": 5,
}

# XML 1.0 forbids C0 control characters other than tab, LF, and CR.
_INVALID_XML_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _sanitize_xml_text(value: str) -> str:
    return _INVALID_XML_CHARS_RE.sub("", value)


def _is_below_fail_on(severity: str, fail_on: str | None) -> bool:
    if not fail_on or fail_on.lower() == "never":
        return False
    threshold = _SEV_ORDER.get(fail_on.lower())
    if threshold is None:
        return False
    return _SEV_ORDER.get(severity.lower(), 5) > threshold


def _skip_reason(
    finding: dict[str, Any],
    severity: str,
    fail_on: str | None,
    include_low_confidence: bool,
) -> str | None:
    if _is_below_fail_on(severity, fail_on):
        return f"Severity '{severity}' is below fail-on threshold '{fail_on}'"
    if (
        fail_on
        and fail_on.lower() != "never"
        and not counts_toward_failure(finding, include_low_confidence)
    ):
        if finding.get("accepted_risk"):
            return "Covered by an accepted risk policy"
        return "Low-confidence finding excluded from fail-on threshold"
    return None


def aggregated_report_to_junit(
    report_dict: dict[str, Any],
    fail_on: str | None = None,
    include_low_confidence: bool = False,
) -> str:
    """Convert an AggregatedReport dict to a JUnit XML document string."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for scan_result in report_dict.get("results", []):
        tool = str(scan_result.get("tool") or "argus")
        findings = grouped.setdefault(tool, [])
        findings.extend(scan_result.get("findings", []))

    root = ET.Element("testsuites")
    total_tests = 0
    total_failures = 0
    total_skipped = 0
    default_target = str(report_dict.get("target") or ".")

    for tool, findings in grouped.items():
        suite = ET.SubElement(root, "testsuite", {"name": _sanitize_xml_text(tool)})
        suite_failures = 0
        suite_skipped = 0

        for finding in findings:
            rule_id = str(finding.get("rule_id") or finding.get("title") or "finding")
            file_path = str(finding.get("file") or default_target)
            line = finding.get("line") or 0
            case_name = _sanitize_xml_text(f"{rule_id} {file_path}:{line}")
            testcase = ET.SubElement(
                suite,
                "testcase",
                {"name": case_name, "classname": _sanitize_xml_text(tool)},
            )

            severity = str(finding.get("severity") or "unknown").lower()
            skip_msg = _skip_reason(finding, severity, fail_on, include_low_confidence)
            if skip_msg is not None:
                ET.SubElement(
                    testcase,
                    "skipped",
                    {"message": _sanitize_xml_text(skip_msg)},
                )
                suite_skipped += 1
            else:
                title = _sanitize_xml_text(str(finding.get("title") or "Security finding"))
                guidance = _sanitize_xml_text(
                    str(
                        finding.get("fix_guidance")
                        or finding.get("description")
                        or finding.get("title")
                        or ""
                    )
                )
                failure = ET.SubElement(
                    testcase,
                    "failure",
                    {"message": title, "type": _sanitize_xml_text(severity)},
                )
                failure.text = guidance
                suite_failures += 1

        suite_tests = len(findings)
        suite.set("tests", str(suite_tests))
        suite.set("failures", str(suite_failures))
        suite.set("skipped", str(suite_skipped))
        total_tests += suite_tests
        total_failures += suite_failures
        total_skipped += suite_skipped

    root.set("tests", str(total_tests))
    root.set("failures", str(total_failures))
    root.set("skipped", str(total_skipped))

    ET.indent(root, space="  ")
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="unicode")
