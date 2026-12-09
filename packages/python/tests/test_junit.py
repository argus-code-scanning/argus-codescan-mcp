"""Tests for JUnit XML export and CLI --format junit integration."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from argus.cli import _emit
from argus.formatters.junit import aggregated_report_to_junit


def _sample_report() -> dict:
    return {
        "target": "/app",
        "results": [
            {
                "tool": "argus-languages",
                "findings": [
                    {
                        "title": "SQL Injection",
                        "severity": "high",
                        "scan_type": "sast",
                        "tool": "argus-languages",
                        "file": "app/db.py",
                        "line": 10,
                        "rule_id": "python.sql-injection",
                        "fix_guidance": "Use parameterized queries.",
                    },
                    {
                        "title": "Debug logging enabled",
                        "severity": "low",
                        "scan_type": "sast",
                        "tool": "argus-languages",
                        "file": "app/config.py",
                        "line": 42,
                        "rule_id": "python.debug-log",
                        "fix_guidance": "Disable debug logging in production.",
                    },
                ],
            },
            {
                "tool": "osv",
                "findings": [
                    {
                        "title": "Prototype pollution in lodash",
                        "severity": "critical",
                        "scan_type": "sca",
                        "tool": "osv",
                        "file": "package-lock.json",
                        "line": 1,
                        "rule_id": "GHSA-jf85-cpcp-j695",
                        "description": "Upgrade lodash to >= 4.17.21",
                    }
                ],
            },
            {
                "tool": "gitleaks",
                "findings": [],
            },
        ],
    }


def test_junit_groups_one_testsuite_per_tool() -> None:
    xml_text = aggregated_report_to_junit(_sample_report(), fail_on="high")
    root = ET.fromstring(xml_text)

    assert root.tag == "testsuites"
    assert root.attrib["tests"] == "3"
    assert root.attrib["failures"] == "2"
    assert root.attrib["skipped"] == "1"

    suites = root.findall("testsuite")
    assert [s.attrib["name"] for s in suites] == ["argus-languages", "osv", "gitleaks"]

    lang_suite, osv_suite, gitleaks_suite = suites
    assert lang_suite.attrib == {
        "name": "argus-languages",
        "tests": "2",
        "failures": "1",
        "skipped": "1",
    }
    assert osv_suite.attrib == {"name": "osv", "tests": "1", "failures": "1", "skipped": "0"}
    assert gitleaks_suite.attrib == {
        "name": "gitleaks",
        "tests": "0",
        "failures": "0",
        "skipped": "0",
    }


def test_junit_testcase_naming_failure_and_skipped() -> None:
    xml_text = aggregated_report_to_junit(_sample_report(), fail_on="high")
    root = ET.fromstring(xml_text)
    lang_cases = root.findall("./testsuite[@name='argus-languages']/testcase")

    assert len(lang_cases) == 2

    high_case = lang_cases[0]
    assert high_case.attrib["name"] == "python.sql-injection app/db.py:10"
    failure = high_case.find("failure")
    assert failure is not None
    assert failure.attrib["message"] == "SQL Injection"
    assert failure.text == "Use parameterized queries."
    assert high_case.find("skipped") is None

    low_case = lang_cases[1]
    assert low_case.attrib["name"] == "python.debug-log app/config.py:42"
    assert low_case.find("failure") is None
    assert low_case.find("skipped") is not None


def test_junit_escapes_special_xml_characters() -> None:
    report = {
        "target": "/app",
        "results": [
            {
                "tool": "argus-languages",
                "findings": [
                    {
                        "title": "XSS via <script> & innerHTML ]]> payload",
                        "severity": "high",
                        "scan_type": "sast",
                        "tool": "argus-languages",
                        "file": "src/a&b<1>.ts",
                        "line": 7,
                        "rule_id": "ts.xss",
                        "fix_guidance": "Escape < & ]]> before rendering.",
                    }
                ],
            }
        ],
    }

    xml_text = aggregated_report_to_junit(report, fail_on="high")
    assert "]]>" not in xml_text
    root = ET.fromstring(xml_text)

    tc = root.find("./testsuite/testcase")
    assert tc is not None
    assert tc.attrib["name"] == "ts.xss src/a&b<1>.ts:7"
    failure = tc.find("failure")
    assert failure is not None
    assert failure.attrib["message"] == "XSS via <script> & innerHTML ]]> payload"
    assert failure.text == "Escape < & ]]> before rendering."


def test_junit_cli_emit_writes_valid_xml(tmp_path: Path) -> None:
    out_file = tmp_path / "junit.xml"
    exit_code = _emit(
        _sample_report(),
        fmt="junit",
        output_file=str(out_file),
        min_sev="low",
        fail_on="high",
    )
    assert exit_code == 1
    root = ET.fromstring(out_file.read_text(encoding="utf-8"))
    assert root.tag == "testsuites"
    assert root.attrib["failures"] == "2"
    assert root.attrib["skipped"] == "1"


def test_junit_fail_on_never_emits_all_failures() -> None:
    xml_text = aggregated_report_to_junit(_sample_report(), fail_on="never")
    root = ET.fromstring(xml_text)
    assert root.attrib == {"tests": "3", "failures": "3", "skipped": "0"}
    assert len(root.findall(".//failure")) == 3
    assert len(root.findall(".//skipped")) == 0


def test_junit_skips_accepted_risk_and_low_confidence_until_included() -> None:
    report = {
        "target": "/app",
        "results": [
            {
                "tool": "argus-languages",
                "findings": [
                    {
                        "title": "Accepted risk finding",
                        "severity": "high",
                        "tool": "argus-languages",
                        "file": "app/a.py",
                        "line": 1,
                        "rule_id": "py.risk",
                        "accepted_risk": {
                            "id": "AR-1",
                            "reason": "Mitigated by WAF",
                            "expires": "2099-01-01",
                        },
                    },
                    {
                        "title": "Low-confidence SQLi",
                        "severity": "high",
                        "tool": "argus-languages",
                        "file": "app/b.py",
                        "line": 2,
                        "rule_id": "py.sqli",
                        "confidence": "low",
                    },
                ],
            }
        ],
    }

    default_root = ET.fromstring(aggregated_report_to_junit(report, fail_on="high"))
    assert default_root.attrib == {"tests": "2", "failures": "0", "skipped": "2"}
    cases = default_root.findall("./testsuite/testcase")
    assert cases[0].find("skipped") is not None
    assert "accepted risk" in cases[0].find("skipped").attrib["message"].lower()
    assert cases[1].find("skipped") is not None
    assert "low-confidence" in cases[1].find("skipped").attrib["message"].lower()

    included_root = ET.fromstring(
        aggregated_report_to_junit(report, fail_on="high", include_low_confidence=True)
    )
    assert included_root.attrib == {"tests": "2", "failures": "1", "skipped": "1"}
    inc_cases = included_root.findall("./testsuite/testcase")
    assert inc_cases[0].find("skipped") is not None
    assert inc_cases[1].find("failure") is not None


def test_junit_cli_emit_writes_utf8_non_ascii(tmp_path: Path) -> None:
    title = "SQLAlchemy text() with f-string — SQL injection risk (日本)"
    guidance = "Use parameterized queries — never interpolate user input (例)."
    report = {
        "target": "/app",
        "results": [
            {
                "tool": "argus-languages",
                "findings": [
                    {
                        "title": title,
                        "severity": "high",
                        "scan_type": "sast",
                        "tool": "argus-languages",
                        "file": "src/日本/db.py",
                        "line": 12,
                        "rule_id": "py.sqli",
                        "fix_guidance": guidance,
                    }
                ],
            }
        ],
    }

    out_file = tmp_path / "junit-utf8.xml"
    exit_code = _emit(
        report,
        fmt="junit",
        output_file=str(out_file),
        min_sev="low",
        fail_on="high",
    )
    assert exit_code == 1

    raw = out_file.read_text(encoding="utf-8")
    root = ET.fromstring(raw)
    tc = root.find("./testsuite/testcase")
    assert tc is not None
    assert tc.attrib["name"] == "py.sqli src/日本/db.py:12"
    failure = tc.find("failure")
    assert failure is not None
    assert failure.attrib["message"] == title
    assert failure.text == guidance
