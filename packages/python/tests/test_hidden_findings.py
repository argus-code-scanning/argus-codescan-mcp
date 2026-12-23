"""The stderr total and the report total agree when --min-severity hides findings (#347)."""

from __future__ import annotations

import json

from argus.cli import _emit
from argus.utils import completion_line, hidden_by_severity, hidden_findings_note


def _report() -> dict:
    return {
        "target": ".",
        "summary": {"tools_unavailable": []},
        "results": [
            {
                "tool": "argus-languages",
                "scan_type": "sast",
                "findings": [
                    {"title": "Weak hash", "severity": "low", "file": "a.py", "line": 1},
                    {"title": "Debug note", "severity": "info", "file": "a.py", "line": 2},
                    {"title": "Another note", "severity": "info", "file": "b.py", "line": 3},
                ],
            }
        ],
    }


def test_hidden_counts_and_note() -> None:
    report = _report()
    assert hidden_by_severity(report, "low") == {"info": 2}
    assert hidden_by_severity(report, "info") == {}
    assert hidden_by_severity(report, "medium") == {"low": 1, "info": 2}
    assert hidden_findings_note({"info": 2}, "low") == (
        "2 info findings hidden (below low). Use --min-severity info to show them."
    )
    assert hidden_findings_note({"low": 1, "info": 2}, "medium").startswith(
        "1 low and 2 info findings hidden"
    )
    assert hidden_findings_note({}, "low") == ""


def test_completion_line_matches_the_report() -> None:
    report = _report()
    assert completion_line("Scan", report, "low") == (
        "Scan complete. 1 finding(s) shown, 2 info hidden (min severity: low)."
    )
    assert completion_line("Review", report, "info") == "Review complete. 3 finding(s) found."


def test_markdown_report_total_and_note(capsys) -> None:
    _emit(_report(), "markdown", None, "low", "never")
    out = capsys.readouterr().out
    assert "**Total findings:** 1" in out
    assert "2 info findings hidden (below low). Use --min-severity info to show them." in out


def test_json_report_lists_hidden_counts(capsys) -> None:
    _emit(_report(), "json", None, "low", "never")
    summary = json.loads(capsys.readouterr().out)["summary"]
    assert summary["total_findings"] == 1
    assert summary["hidden_by_severity"] == {"info": 2}


def test_table_report_shows_note(capsys) -> None:
    _emit(_report(), "table", None, "low", "never")
    assert "2 info findings hidden" in capsys.readouterr().out


def test_no_note_when_nothing_is_hidden(capsys) -> None:
    _emit(_report(), "markdown", None, "info", "never")
    out = capsys.readouterr().out
    assert "**Total findings:** 3" in out
    assert "hidden" not in out
