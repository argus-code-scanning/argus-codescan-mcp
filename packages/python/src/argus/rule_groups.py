"""`--group-by rule`: one line per rule instead of one per finding (#385).

A large codebase can turn up hundreds of findings from a handful of rules. Grouping them
shows which rules to fix first: severity, rule, how many findings, where most of them are,
and the rule's fix in one sentence.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

TOP_FILES = 3

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


def _rule_key(finding: dict[str, Any], tool: str) -> str:
    # Findings without a rule id (some SCA and DAST tools) group by tool and title instead.
    return finding.get("rule_id") or f"{finding.get('tool') or tool}: {finding.get('title', '')}"


def _first_sentence(text: str) -> str:
    line = text.strip().splitlines()[0] if text.strip() else ""
    return line if len(line) <= 120 else line[:119] + "…"


def group_findings_by_rule(report_dict: dict[str, Any]) -> list[dict[str, Any]]:
    """Group the report's findings by rule, most severe first, then most findings."""
    groups: dict[str, dict[str, Any]] = {}
    files: dict[str, Counter[str]] = {}
    for result in report_dict.get("results", []):
        for finding in result.get("findings", []):
            key = _rule_key(finding, result.get("tool", ""))
            severity = finding.get("severity", "unknown")
            group = groups.setdefault(
                key,
                {
                    "severity": severity,
                    "rule_id": key,
                    "title": finding.get("title", ""),
                    "count": 0,
                },
            )
            group["count"] += 1
            if _SEV_RANK.get(severity, 5) < _SEV_RANK.get(group["severity"], 5):
                group["severity"] = severity
            if not group.get("fix") and finding.get("fix_guidance"):
                group["fix"] = _first_sentence(finding["fix_guidance"])
            location = finding.get("file") or finding.get("package") or ""
            if location:
                files.setdefault(key, Counter())[location] += 1

    out = []
    for key, group in groups.items():
        ranked = sorted(files.get(key, Counter()).items(), key=lambda item: (-item[1], item[0]))
        group["files"] = [name for name, _ in ranked[:TOP_FILES]]
        group["more_files"] = max(len(ranked) - TOP_FILES, 0)
        group.setdefault("fix", "")
        out.append(group)
    out.sort(key=lambda g: (_SEV_RANK.get(g["severity"], 5), -g["count"], g["rule_id"]))
    return out


def _files_cell(group: dict[str, Any]) -> str:
    more = f" +{group['more_files']} more" if group["more_files"] else ""
    return ", ".join(group["files"]) + more


def format_rule_groups_table(groups: list[dict[str, Any]], target: str) -> str:
    """Plain-text table, one row per rule."""
    lines = [f"\nTarget: {target}", f"Rules with findings: {len(groups)}\n"]
    if not groups:
        lines.append("No findings.")
        return "\n".join(lines) + "\n"
    rule_w = max(min(max(len(g["rule_id"]) for g in groups), 40), len("RULE"))
    files_w = max(len(_files_cell(g)) for g in groups + [{"files": ["TOP FILES"], "more_files": 0}])
    lines.append(
        f"{'SEVERITY':<10}  {'RULE':<{rule_w}}  {'COUNT':>5}  {'TOP FILES':<{files_w}}  FIX"
    )
    for g in groups:
        rule = g["rule_id"] if len(g["rule_id"]) <= rule_w else g["rule_id"][: rule_w - 1] + "…"
        lines.append(
            f"{g['severity']:<10}  {rule:<{rule_w}}  {g['count']:>5}  "
            f"{_files_cell(g):<{files_w}}  {g['fix']}".rstrip()
        )
    return "\n".join(lines) + "\n"


def format_rule_groups_markdown(groups: list[dict[str, Any]], target: str) -> str:
    """Markdown table, one row per rule."""
    lines = [f"# Findings by rule — `{target}`\n"]
    if not groups:
        lines.append("No findings.")
        return "\n".join(lines) + "\n"
    lines.append("| Severity | Rule | Count | Top files | Fix |")
    lines.append("|----------|------|-------|-----------|-----|")
    for g in groups:
        cells = [g["fix"], _files_cell(g)]
        fix, top = (cell.replace("|", "\\|") for cell in cells)
        lines.append(f"| {g['severity']} | `{g['rule_id']}` | {g['count']} | {top} | {fix} |")
    return "\n".join(lines) + "\n"
