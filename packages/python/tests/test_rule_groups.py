import json

import pytest

from argus.cli import _emit, build_parser


def _finding(rule_id, severity, file, fix=""):
    return {
        "title": f"{rule_id} title",
        "severity": severity,
        "scan_type": "sast",
        "tool": "semgrep",
        "file": file,
        "line": 1,
        "rule_id": rule_id,
        "fix_guidance": fix,
    }


def _report():
    findings = [
        _finding("sql-injection", "high", "app/db.py", "Use parameterized queries."),
        _finding("sql-injection", "high", "app/db.py"),
        _finding("sql-injection", "high", "app/api.py"),
        _finding("sql-injection", "high", "app/admin.py"),
        _finding("sql-injection", "high", "app/report.py"),
        _finding("hardcoded-secret", "critical", "config.py", "Move it to an env var."),
        _finding("weak-hash", "high", "app/auth.py"),
        _finding("debug-enabled", "low", "settings.py"),
    ]
    return {
        "target": ".",
        "results": [
            {"tool": "semgrep", "scan_type": "sast", "tool_available": True, "findings": findings}
        ],
        "summary": {},
    }


def test_group_by_rule_is_a_scan_option():
    args = build_parser().parse_args(["scan", "all", ".", "--group-by", "rule"])
    assert args.group_by == "rule"


def test_group_by_rule_json_lists_rules_by_severity_then_count(capsys):
    assert _emit(_report(), "json", None, "low", "never", group_by="rule") == 0
    out = json.loads(capsys.readouterr().out)

    groups = out["rule_groups"]
    assert [g["rule_id"] for g in groups] == [
        "hardcoded-secret",
        "sql-injection",
        "weak-hash",
        "debug-enabled",
    ]
    sql = groups[1]
    assert sql["severity"] == "high"
    assert sql["count"] == 5
    assert sql["files"] == ["app/db.py", "app/admin.py", "app/api.py"]
    assert sql["more_files"] == 1
    assert sql["fix"] == "Use parameterized queries."
    assert len(out["results"][0]["findings"]) == 8


def test_group_by_rule_table_shows_top_files_and_more(capsys):
    _emit(_report(), "table", None, "low", "never", group_by="rule")
    out = capsys.readouterr().out

    assert "SEVERITY" in out and "TOP FILES" in out and "FIX" in out
    row = next(line for line in out.splitlines() if "sql-injection" in line)
    assert "app/db.py, app/admin.py, app/api.py +1 more" in row
    assert row.endswith("Use parameterized queries.")
    assert out.index("hardcoded-secret") < out.index("sql-injection") < out.index("debug-enabled")


def test_group_by_rule_markdown(capsys):
    _emit(_report(), "markdown", None, "low", "never", group_by="rule")
    out = capsys.readouterr().out

    assert "| Severity | Rule | Count | Top files | Fix |" in out
    assert "| high | `sql-injection` | 5 |" in out


@pytest.mark.parametrize("fail_on, expected", [("critical", 1), ("never", 0)])
def test_group_by_rule_keeps_fail_on(capsys, fail_on, expected):
    assert _emit(_report(), "table", None, "low", fail_on, group_by="rule") == expected


def test_without_group_by_json_is_unchanged(capsys):
    _emit(_report(), "json", None, "low", "never")
    assert "rule_groups" not in json.loads(capsys.readouterr().out)


def test_group_by_rule_json_only_adds_rule_groups(capsys):
    # Existing consumers of the JSON report must not break: the findings and every
    # other key stay byte for byte the same, and rule_groups is added after them.
    _emit(_report(), "json", None, "low", "never")
    plain = capsys.readouterr().out
    _emit(_report(), "json", None, "low", "never", group_by="rule")
    grouped = json.loads(capsys.readouterr().out)

    assert list(grouped)[-1] == "rule_groups"
    del grouped["rule_groups"]
    assert json.dumps(grouped, indent=2) + "\n" == plain


@pytest.mark.asyncio
async def test_mcp_scan_summary_groups_by_rule(tmp_path):
    from argus.cloud_upload import ScanTimer
    from argus.models import AggregatedReport, Finding, ScanResult, ScanType, Severity
    from argus.server import _finish_scan

    result = ScanResult(tool="semgrep", scan_type=ScanType.SAST, target=str(tmp_path))
    for file in ("a.py", "b.py"):
        result.findings.append(
            Finding(
                title="SQL injection",
                severity=Severity.HIGH,
                scan_type=ScanType.SAST,
                tool="semgrep",
                file=file,
                rule_id="sql-injection",
            )
        )
    report = AggregatedReport(target=str(tmp_path), results=[result])

    out = await _finish_scan(report, scan_type="all", timer=ScanTimer(), group_by_rule=True)
    assert "| high | `sql-injection` | 2 | a.py, b.py |" in out[0].text

    out = await _finish_scan(
        report, scan_type="all", timer=ScanTimer(), fmt="json", group_by_rule=True
    )
    grouped = json.loads(out[0].text)
    assert grouped["rule_groups"][0]["count"] == 2

    plain = await _finish_scan(report, scan_type="all", timer=ScanTimer(), fmt="json")
    del grouped["rule_groups"]
    assert grouped == json.loads(plain[0].text)


def test_scan_tools_declare_summary():
    import asyncio

    from argus.server import list_tools

    tools = {tool.name: tool for tool in asyncio.run(list_tools())}
    scan_tools = [name for name in tools if name.startswith("scan_") and name != "scan_vibe"]
    assert "scan_all" in scan_tools and "scan_sast" in scan_tools
    for name in scan_tools:
        assert tools[name].input_schema["properties"]["summary"]["type"] == "boolean", name
    # scan_vibe already returns its own summary.
    assert "summary" not in tools["scan_vibe"].input_schema["properties"]
