"""Standalone CLI for argus-scan.

Runs security scans directly from the terminal — no AI, no token,
no subscription needed. Just Python + the open-source scanner tools.

Usage:
    argus scan code /path/to/flutter-app   # Dart + Android/iOS Flutter config     # built-in Java, PHP, Terraform, Ansible, …
    argus scan sca  /path/to/project
    argus scan secrets /path/to/repo
    argus scan iac /path/to/infra
    argus scan terraform /path/to/tf
    argus scan ansible /path/to/playbooks
    argus scan ml /path/to/ml-project
    argus scan malware /path/to/project
    argus scan pci /path/to/project
    argus scan all /path/to/project
    argus scan dast http://localhost:3000
    argus scan container nginx:latest
    argus review .                 # local code review — git-changed files only
    argus review . --staged        # only staged files
    argus review . --base main     # changes vs main (+ local dirty files)
    argus tools        # list installed scanners
    argus mcp          # start MCP server (for AI clients)
    argus ci pr-paths --base <sha> --limit 50 -o scan-paths.txt
    argus ci pr-comment --sarif results/*.sarif -o comment.md
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from collections.abc import Callable, Coroutine
from pathlib import Path

from argus.models import AggregatedReport, ScanResult
from argus.policy import DataPolicy
from argus.utils import (
    completion_line,
    format_markdown_report,
    hidden_by_severity,
    hidden_findings_note,
    is_tool_available,
    refresh_report_summary,
    skipped_note,
    with_skipped_note,
)

_CLASSIFICATIONS = {"pii", "phi", "pci", "confidential", "public", "unset"}


def _parse_classifications(value: str) -> str:
    tags = {tag.strip().lower() for tag in value.split(",") if tag.strip()}
    invalid = tags - _CLASSIFICATIONS
    if not tags or invalid:
        choices = ", ".join(sorted(_CLASSIFICATIONS))
        raise argparse.ArgumentTypeError(f"expected comma-separated classifications: {choices}")
    return ",".join(sorted(tags))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="argus",
        description=(
            "Code security scanner — SAST, DAST, SCA, Secrets, IaC, Terraform, Ansible, ML/AI, Malware.\n"
            "All scanners are open-source. No AI token or subscription needed for CLI use."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="store_true", help="Print version and exit")

    sub = parser.add_subparsers(dest="command", metavar="command")

    # ── scan ────────────────────────────────────────────────────────────────
    scan_p = sub.add_parser("scan", help="Run a security scan")
    scan_sub = scan_p.add_subparsers(dest="scan_type", metavar="type")

    # Common flags shared by most scan subcommands
    def _add_common(
        p: argparse.ArgumentParser,
        has_target: bool = True,
        paths_file: bool = True,
    ) -> None:
        if has_target:
            p.add_argument("target", help="Path to file, directory, URL, or image to scan")
        if paths_file:
            p.add_argument(
                "--paths-file",
                metavar="FILE",
                help=(
                    "Scan each path in FILE (one per line) instead of the whole target. "
                    "Blank lines and # comments are ignored. The target is still used "
                    "to discover .argus.yml."
                ),
            )
        p.add_argument(
            "--format",
            "-f",
            choices=["markdown", "json", "table", "sarif", "junit"],
            default="markdown",
            help="Output format (default: markdown)",
        )
        p.add_argument(
            "--group-by",
            choices=["rule"],
            help=(
                "Summarize findings per rule: severity, count, top files and fix "
                "(table, markdown and json; json adds a rule_groups list)"
            ),
        )
        p.add_argument(
            "--timeout",
            "-t",
            type=int,
            default=300,
            help="Timeout in seconds per tool (default: 300)",
        )
        p.add_argument(
            "--output",
            "-o",
            metavar="FILE",
            help="Write output to FILE instead of stdout",
        )
        p.add_argument(
            "--min-severity",
            "-s",
            choices=["critical", "high", "medium", "low", "info"],
            default="low",
            help="Only show findings at or above this severity (default: low)",
        )
        p.add_argument(
            "--classification",
            metavar="TAGS",
            type=_parse_classifications,
            help=(
                "Only show findings with these comma-separated data classifications "
                "(pii, phi, pci, confidential, public, unset)"
            ),
        )
        redact = p.add_mutually_exclusive_group()
        redact.add_argument(
            "--redact-pii",
            dest="redact_pii",
            action="store_const",
            const=True,
            default=None,
            help=(
                "Mask personal data (emails, phone, SSN/NI, card numbers) in the output. "
                "Default: on for SARIF and JUnit, off for terminal and JSON (data_policy in .argus.yml)"
            ),
        )
        redact.add_argument(
            "--no-redact-pii",
            dest="redact_pii",
            action="store_const",
            const=False,
            help="Never mask personal data in the output (overrides data_policy)",
        )
        p.add_argument(
            "--tools",
            metavar="TOOL",
            nargs="+",
            help="Run only specific tools (space-separated)",
        )
        p.add_argument(
            "--fail-on",
            choices=["critical", "high", "medium", "low", "never"],
            default="never",
            help="Exit with code 1 if findings at this severity or above are found",
        )
        p.add_argument(
            "--no-network",
            action="store_true",
            help="Skip online lookups such as the OSV known-malicious package check "
            "(same as ARGUS_NO_NETWORK=1)",
        )
        p.add_argument(
            "--registry-check",
            action="store_true",
            help="Look up dependencies on npm / PyPI: flag names that don't exist (possibly "
            "AI-hallucinated) and packages first published in the last 30 days",
        )
        p.add_argument(
            "--fail-on-low-confidence",
            action="store_true",
            help="Also let low-confidence rule matches trigger --fail-on (off by default)",
        )
        p.add_argument(
            "--upload",
            action="store_true",
            help="Upload results to Argus cloud dashboard (requires ARGUS_API_KEY)",
        )
        p.add_argument(
            "--no-upload",
            action="store_true",
            help="Skip cloud upload even when ARGUS_API_KEY is set",
        )
        p.add_argument(
            "--policy",
            metavar="FILE",
            help="Path to .argus.yml policy file (default: auto-discover from target)",
        )
        p.add_argument(
            "--baseline",
            metavar="FILE",
            help="Baseline scan JSON — only report new findings (overrides policy baseline)",
        )
        p.add_argument(
            "--no-persist",
            action="store_true",
            help=(
                "Leave nothing on disk: print the report to stdout only (no --output) and "
                "delete all scanner temp files after the run"
            ),
        )
        p.add_argument(
            "--artifacts-dir",
            metavar="DIR",
            help=(
                "Keep this run's temp files (Argus and scanners) in a private directory "
                "under DIR, deleted after the run"
            ),
        )

    sast_p = scan_sub.add_parser("sast", help="Static Application Security Testing")
    _add_common(sast_p)
    sast_p.add_argument("--semgrep-config", default="auto", help="Semgrep ruleset (default: auto)")

    code_p = scan_sub.add_parser(
        "code",
        help="Built-in multi-language code scan (Java, PHP, Terraform, Ansible, … — no extra tools)",
    )
    _add_common(code_p)

    ml_p = scan_sub.add_parser(
        "ml",
        help="AI/ML security scan — unsafe model loading, LLM API keys, prompt injection (built-in)",
    )
    _add_common(ml_p)

    malware_p = scan_sub.add_parser(
        "malware",
        help="Malware / backdoor / crypto-miner / BAT-PS1 heuristics (built-in, not antivirus)",
    )
    _add_common(malware_p)

    threats_p = scan_sub.add_parser(
        "threats",
        help="Known indicators of compromise (IOCs): abuse.ch feeds with ARGUS_ABUSECH_AUTH_KEY, "
        "plus .argus/iocs.txt",
    )
    _add_common(threats_p)

    pci_p = scan_sub.add_parser(
        "pci",
        help="PCI-DSS cardholder-data heuristics — CVV storage, PANs in logs or source, http:// card data (built-in)",
    )
    _add_common(pci_p)

    pii_p = scan_sub.add_parser(
        "pii",
        help="Personal data: emails, phones, SSN/NI numbers, names and addresses hardcoded in "
        "code, config and fixtures, PII in logs, Luhn-valid card numbers (built-in)",
    )
    _add_common(pii_p)

    privacy_p = scan_sub.add_parser(
        "privacy",
        help="GDPR/CCPA code patterns: trackers without consent, no data deletion/export, "
        "no retention, PII in logs, non-EU storage (built-in; not a legal assessment)",
    )
    _add_common(privacy_p)

    vibe_p = scan_sub.add_parser(
        "vibe",
        help="Launch check for apps built with AI tools (Cursor, Lovable, Bolt, v0): Supabase "
        "RLS, Firebase rules, exposed keys, unprotected routes. Score, plain fixes and a prompt "
        "per finding (built-in)",
    )
    _add_common(vibe_p)

    sca_p = scan_sub.add_parser("sca", help="Software Composition Analysis (dependencies)")
    _add_common(sca_p)

    sec_p = scan_sub.add_parser("secrets", help="Secret / credential scanning")
    _add_common(sec_p)

    iac_p = scan_sub.add_parser("iac", help="Infrastructure-as-Code scanning")
    _add_common(iac_p)
    iac_p.add_argument(
        "--framework", help="IaC framework: terraform, kubernetes, dockerfile, helm, ansible…"
    )

    tf_p = scan_sub.add_parser("terraform", help="Terraform-specific security scan")
    _add_common(tf_p)

    ans_p = scan_sub.add_parser("ansible", help="Ansible playbook / role security scan")
    _add_common(ans_p)
    ans_p.add_argument(
        "--profile",
        choices=["min", "basic", "moderate", "safety", "shared", "production"],
        default="safety",
        help="ansible-lint profile (default: safety)",
    )

    dast_p = scan_sub.add_parser("dast", help="Dynamic Application Security Testing (live URL)")
    _add_common(dast_p, paths_file=False)

    ctr_p = scan_sub.add_parser("container", help="Container image vulnerability scan")
    _add_common(ctr_p, paths_file=False)

    all_p = scan_sub.add_parser("all", help="Run all applicable scans")
    _add_common(all_p)
    all_p.add_argument("--url", metavar="URL", help="Also run DAST against this URL")
    all_p.add_argument("--image", metavar="IMAGE", help="Also scan this container image")

    # Scan types added by installed packages (argus.scan_plugins entry points)
    from argus.plugins import register_plugin_parsers

    register_plugin_parsers(scan_sub, _add_common, builtin=set(scan_sub.choices))

    # ── compare ─────────────────────────────────────────────────────────────
    cmp_p = sub.add_parser("compare", help="Diff two scan JSON reports (baseline vs current)")
    cmp_p.add_argument("baseline", help="Path to baseline scan JSON")
    cmp_p.add_argument("current", help="Path to current scan JSON")
    cmp_p.add_argument(
        "--format",
        "-f",
        choices=["json", "markdown"],
        default="json",
        help="Output format (default: json)",
    )
    cmp_p.add_argument(
        "--output",
        "-o",
        metavar="FILE",
        help="Write output to FILE instead of stdout",
    )
    cmp_p.add_argument(
        "--fail-on-new",
        action="store_true",
        help="Exit 1 if any new findings exist vs baseline",
    )

    # ── ci ──────────────────────────────────────────────────────────────────
    ci_p = sub.add_parser("ci", help="Helpers for CI jobs")
    ci_sub = ci_p.add_subparsers(dest="ci_command", metavar="command")
    pr_paths_p = ci_sub.add_parser(
        "pr-paths",
        help="List changed files for a pull request scan (git diff), or fall back to a full scan",
    )
    pr_paths_p.add_argument(
        "--base", required=True, help="Base git revision (pull request base SHA)"
    )
    pr_paths_p.add_argument("--head", default="HEAD", help="Head git revision (default: HEAD)")
    pr_paths_p.add_argument(
        "--limit",
        type=int,
        default=50,
        help="Fall back to a full scan when more than this many files changed (default: 50)",
    )
    pr_paths_p.add_argument(
        "--full-target",
        default=".",
        help="Path written when falling back to a full scan (default: .)",
    )
    pr_paths_p.add_argument(
        "--repo",
        default=".",
        help="Git repository root (default: .)",
    )
    pr_paths_p.add_argument(
        "--output",
        "-o",
        metavar="FILE",
        help="Write newline-separated scan paths to FILE",
    )
    pr_paths_p.add_argument(
        "--github-output",
        metavar="FILE",
        help="Append mode and changed_count to a GitHub Actions output file",
    )
    pr_comment_p = ci_sub.add_parser(
        "pr-comment",
        help="Build the pull request comment (summary table + top fix suggestions) from SARIF",
    )
    pr_comment_p.add_argument(
        "--sarif",
        nargs="+",
        required=True,
        metavar="FILE",
        help="Argus SARIF files to summarise (missing files are noted in the comment)",
    )
    pr_comment_p.add_argument(
        "--scope-mode",
        choices=["changed", "full", "empty"],
        help="Scan scope from 'argus ci pr-paths' (mode output)",
    )
    pr_comment_p.add_argument(
        "--changed-count",
        type=_optional_int,
        help="Number of changed files from 'argus ci pr-paths'",
    )
    pr_comment_p.add_argument("--run-url", help="Link to the CI run")
    pr_comment_p.add_argument(
        "--dashboard-url",
        help="Link to the cloud dashboard run (default: $ARGUS_DASHBOARD_URL)",
    )
    pr_comment_p.add_argument(
        "--max-suggestions",
        type=int,
        default=5,
        help="Number of fix suggestions to list (default: 5)",
    )
    pr_comment_p.add_argument(
        "--output",
        "-o",
        metavar="FILE",
        help="Write the comment Markdown to FILE instead of stdout",
    )

    # ── review (local code review — changed files only) ─────────────────────
    review_p = sub.add_parser(
        "review",
        help="Local code review — scan only git-changed (or staged) files",
    )
    review_p.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Git repository path (default: current directory)",
    )
    _add_common(review_p, has_target=False, paths_file=False)
    review_p.add_argument(
        "--staged",
        action="store_true",
        help="Only review staged files (git diff --cached)",
    )
    review_p.add_argument(
        "--base",
        metavar="REF",
        help="Review changes vs REF (e.g. main, origin/main) plus local dirty files",
    )
    review_p.add_argument(
        "--semgrep-config",
        default="auto",
        help="Semgrep ruleset for the review SAST pass (default: auto)",
    )

    # ── unit-test ───────────────────────────────────────────────────────────
    ut_p = sub.add_parser(
        "unit-test",
        help="Is your app tested? Test runner, untested routes that change data, tests that "
        "assert nothing, .only/.skip left in, CI, end-to-end tests. Score and a prompt per item "
        "that writes the tests (reads files, runs nothing)",
    )
    ut_p.add_argument("target", nargs="?", default=".", help="Project directory (default: .)")
    ut_p.add_argument(
        "--format", "-f", choices=["markdown", "json"], default="markdown", help="Output format"
    )
    ut_p.add_argument("--output", "-o", metavar="FILE", help="Write output to FILE")
    ut_p.add_argument(
        "--fail-under",
        type=int,
        metavar="SCORE",
        help="Exit 1 when the testing score is below SCORE (0-100), e.g. in CI",
    )

    # ── fix ─────────────────────────────────────────────────────────────────
    fix_p = sub.add_parser("fix", help="Write fixes you ask for (scans never change files)")
    fix_sub = fix_p.add_subparsers(dest="fix_command", metavar="fix")
    rls_p = fix_sub.add_parser(
        "rls",
        help="Supabase: write a migration that turns Row Level Security on for every public "
        "table without it, with owner-only policies where a table has an owner column. "
        "Prints it unless --write is given",
    )
    rls_p.add_argument("target", nargs="?", default=".", help="Project directory (default: .)")
    rls_p.add_argument(
        "--write",
        action="store_true",
        help="Save it as supabase/migrations/<timestamp>_argus_enable_rls.sql",
    )
    rls_p.add_argument("--output", "-o", metavar="FILE", help="Save it to FILE instead")

    # ── tools ───────────────────────────────────────────────────────────────
    sub.add_parser("tools", help="List installed security tools and their status")

    # ── mcp ─────────────────────────────────────────────────────────────────
    mcp_p = sub.add_parser("mcp", help="Start the MCP server (for AI clients like Cursor / Claude)")
    mcp_p.add_argument(
        "--config",
        action="store_true",
        help="Print ready-to-paste MCP client config JSON and exit",
    )

    return parser


# ── Output helpers ────────────────────────────────────────────────────────────

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
_SEV_COLORS = {
    "critical": "\033[91m",  # bright red
    "high": "\033[31m",  # red
    "medium": "\033[33m",  # yellow
    "low": "\033[34m",  # blue
    "info": "\033[37m",  # grey
    "unknown": "\033[37m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"


def _supports_color() -> bool:
    return sys.stdout.isatty()


def _color(text: str, sev: str) -> str:
    if not _supports_color():
        return text
    return f"{_SEV_COLORS.get(sev, '')}{text}{_RESET}"


def _print_table(report_dict: dict) -> None:
    """Print a compact table of findings to stdout."""
    summary = report_dict.get("summary", {})
    target = report_dict.get("target", "")

    print(f"\n{_BOLD}Target:{_RESET} {target}")
    print(f"{_BOLD}Total findings:{_RESET} {summary.get('total_findings', 0)}")
    if summary.get("hidden_note"):
        print(f"{_DIM}{summary['hidden_note']}{_RESET}")
    print()

    # Severity summary bar
    sev_parts = []
    for sev in ("critical", "high", "medium", "low", "info"):
        count = summary.get("by_severity", {}).get(sev, 0)
        if count:
            sev_parts.append(_color(f"{count} {sev}", sev))
    if sev_parts:
        print("  " + "  ".join(sev_parts))
    print()

    col_w = {"sev": 10, "tool": 18, "file": 35, "line": 6, "title": 55}

    header = (
        f"{'Severity':<{col_w['sev']}}  "
        f"{'Tool':<{col_w['tool']}}  "
        f"{'File':<{col_w['file']}}  "
        f"{'Line':<{col_w['line']}}  "
        f"Title"
    )
    print(_BOLD + header + _RESET if _supports_color() else header)
    print("─" * (sum(col_w.values()) + 8))

    for result in report_dict.get("results", []):
        if not result.get("tool_available"):
            print(f"  ⚠  {result['tool']} — not installed")
            continue
        for f in result.get("findings", []):
            sev = f.get("severity", "unknown")
            file_short = Path(f.get("file", "")).name or f.get("file", "")
            if f.get("package"):
                # SCA: the package and installed version say more than the lockfile name.
                version = (f.get("version") or "").split(", ")[-1]
                file_short = f"{f['package']}@{version}" if version else f["package"]
            if len(file_short) > col_w["file"]:
                file_short = "…" + file_short[-(col_w["file"] - 1) :]
            title = f.get("title", "")
            if len(title) > col_w["title"]:
                title = title[: col_w["title"] - 1] + "…"

            row = (
                f"{sev:<{col_w['sev']}}  "
                f"{result['tool']:<{col_w['tool']}}  "
                f"{file_short:<{col_w['file']}}  "
                f"{str(f.get('line') or ''):<{col_w['line']}}  "
                f"{title}"
            )
            print(_color(row, sev))
            pad = " " * (col_w["sev"] + 2)
            accepted = f.get("accepted_risk")
            if accepted:
                why = f": {accepted['reason']}" if accepted.get("reason") else ""
                print(
                    f"{pad}accepted risk until {accepted['expires']}{why} (does not fail the gate)"
                )
            elif f.get("accepted_risk_expired"):
                print(f"{pad}accepted risk EXPIRED on {f['accepted_risk_expired']}: counts again")
            paths = f.get("dependency_paths") or []
            if any(" \u203a " in p for p in paths):  # direct dependencies need no "via"
                more = f" (+{len(paths) - 3} more)" if len(paths) > 3 else ""
                print(f"{pad}via {', '.join(paths[:3])}{more}")
            if f.get("package") and f.get("fix_guidance"):
                print(f"{pad}fix: {f['fix_guidance']}")

    notes = [
        note
        for result in report_dict.get("results", [])
        for note in (result.get("metadata") or {}).get("notes", [])
    ]
    if notes:
        print()
        for note in notes:
            print(f"  Note: {note}")
    skipped = skipped_note(report_dict)
    if skipped:
        print(f"\n{skipped}")
    print()


def _print_policy_notes(report_dict: dict) -> None:
    """Accepted risks that expired, expire soon, matched nothing or lack a date."""
    for note in report_dict.get("policy_notes", []):
        print(f"Policy: {note}", file=sys.stderr)


def _count_failing(report_dict: dict, fail_on: str, include_low_confidence: bool = False) -> int:
    """Number of findings at or above the --fail-on threshold.

    Low-confidence rule matches are left out unless include_low_confidence is set.
    """
    if fail_on == "never":
        return 0
    from argus.models import counts_toward_failure

    threshold = _SEV_ORDER.get(fail_on, 99)
    return sum(
        1
        for result in report_dict.get("results", [])
        for f in result.get("findings", [])
        if _SEV_ORDER.get(f.get("severity", "unknown"), 99) <= threshold
        and counts_toward_failure(f, include_low_confidence)
    )


def _should_fail(report_dict: dict, fail_on: str, include_low_confidence: bool = False) -> bool:
    return _count_failing(report_dict, fail_on, include_low_confidence) > 0


def _hidden_failure_message(
    report_dict: dict,
    by_severity: dict,
    shown: dict,
    fail_on: str,
    min_sev: str,
    classification: str | None,
) -> str | None:
    """Explain a failure caused by findings that the display filters hid (#113)."""
    total = _count_failing(report_dict, fail_on)
    hidden = total - _count_failing(shown, fail_on)
    if total == 0 or hidden == 0:
        return None
    filters = []
    if _count_failing(by_severity, fail_on) < total:
        filters.append(f"--min-severity {min_sev}")
    if classification and _count_failing(shown, fail_on) < _count_failing(by_severity, fail_on):
        filters.append(f"--classification {classification}")
    names = " and ".join(filters)
    noun = "filters" if len(filters) > 1 else "filter"
    return (
        f"Failing: {hidden} finding(s) at or above '{fail_on}' are hidden by {names}. "
        f"Re-run without the {noun} to see them."
    )


def _filter_severity(report_dict: dict, min_sev: str) -> dict:
    """Remove findings below min_sev from report dict."""
    threshold = _SEV_ORDER.get(min_sev, 99)
    import copy

    report = copy.deepcopy(report_dict)
    for result in report.get("results", []):
        result["findings"] = [
            f
            for f in result.get("findings", [])
            if _SEV_ORDER.get(f.get("severity", "unknown"), 99) <= threshold
        ]
    return report


def _filter_classification(report_dict: dict, classifications: str | None) -> dict:
    """Keep findings matching any requested data classification."""
    if not classifications:
        return report_dict
    allowed = {tag.strip().lower() for tag in classifications.split(",") if tag.strip()}
    import copy

    report = copy.deepcopy(report_dict)
    for result in report.get("results", []):
        result["findings"] = [
            finding
            for finding in result.get("findings", [])
            if str(finding.get("data_classification", "unset")).lower() in allowed
        ]
    return report


def _emit(
    report_dict: dict,
    fmt: str,
    output_file: str | None,
    min_sev: str,
    fail_on: str,
    classification: str | None = None,
    include_low_confidence: bool = False,
    data_policy: DataPolicy | None = None,
    redact_flag: bool | None = None,
    vibe_root: str | None = None,
    group_by: str | None = None,
) -> int:
    """Render the report and return the exit code."""
    from argus.formatters.junit import aggregated_report_to_junit
    from argus.formatters.sarif import aggregated_report_to_sarif
    from argus.redaction import redact_report

    by_severity = _filter_severity(report_dict, min_sev)
    filtered = _filter_classification(by_severity, classification)
    refresh_report_summary(filtered)
    hidden = hidden_by_severity(report_dict, min_sev)
    if hidden:
        filtered["summary"]["hidden_by_severity"] = hidden
        filtered["summary"]["hidden_note"] = hidden_findings_note(hidden, min_sev)

    # Redaction happens here, at the output boundary: fail-on above still sees the raw report.
    policy_data = data_policy or DataPolicy()
    redact = policy_data.should_redact(
        leaves_machine=fmt in {"sarif", "junit"}, cli_flag=redact_flag
    )
    if redact or policy_data.max_snippet_lines or policy_data.exclude_fields:
        filtered, masked = redact_report(
            filtered,
            pii=redact,
            max_snippet_lines=policy_data.max_snippet_lines,
            exclude_fields=policy_data.exclude_fields,
        )
        if masked:
            print(f"Redacted {masked} personal data value(s) from the output.", file=sys.stderr)

    vibe = None
    if vibe_root is not None and fmt not in {"sarif", "junit"}:
        from argus.vibe_report import format_vibe_markdown, vibe_summary

        vibe = vibe_summary(filtered, vibe_root, redact_pii=redact)
        filtered["vibe"] = vibe

    groups = None
    if group_by == "rule" and vibe is None:
        from argus.rule_groups import group_findings_by_rule

        if fmt in {"sarif", "junit"}:
            print(f"Note: --group-by is ignored for {fmt} output.", file=sys.stderr)
        else:
            groups = group_findings_by_rule(filtered)

    if vibe is not None and fmt in {"markdown", "table"}:
        text = with_skipped_note(
            format_vibe_markdown(vibe, str(filtered.get("target", ""))), filtered
        )
        fmt = "markdown"
    elif groups is not None and fmt == "json":
        text = json.dumps({**filtered, "rule_groups": groups}, indent=2)
    elif groups is not None:
        from argus.rule_groups import format_rule_groups_markdown, format_rule_groups_table

        render = format_rule_groups_table if fmt == "table" else format_rule_groups_markdown
        text = with_skipped_note(render(groups, str(filtered.get("target", ""))), filtered)
    elif fmt == "json":
        text = json.dumps(filtered, indent=2)
    elif fmt == "sarif":
        text = json.dumps(aggregated_report_to_sarif(filtered), indent=2)
    elif fmt == "junit":
        text = aggregated_report_to_junit(
            filtered, fail_on=fail_on, include_low_confidence=include_low_confidence
        )
    elif fmt == "table":
        import contextlib
        import io

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            _print_table(filtered)
        text = buf.getvalue()
    else:
        text = format_markdown_report(filtered)

    if output_file:
        Path(output_file).write_text(text, encoding="utf-8")
        print(f"Report written to: {output_file}", file=sys.stderr)
        if fmt == "table" and groups is not None:
            print(text)  # still show table on stdout
        elif fmt == "table":
            _print_table(filtered)  # still show table on stdout
    else:
        if fmt == "table" and groups is None:
            _print_table(filtered)
        else:
            print(text)
            from argus.feedback_hint import maybe_show

            maybe_show(fmt)

    # Fail against the full report so --min-severity display filtering
    # cannot hide findings that should still fail CI.
    if not include_low_confidence:
        skipped = _count_failing(report_dict, fail_on, True) - _count_failing(report_dict, fail_on)
        if skipped:
            print(
                f"Note: {skipped} low-confidence finding(s) at or above '{fail_on}' are shown "
                "but do not fail the run. Add --fail-on-low-confidence to count them.",
                file=sys.stderr,
            )
    if not _should_fail(report_dict, fail_on, include_low_confidence):
        return 0
    message = _hidden_failure_message(
        report_dict, by_severity, filtered, fail_on, min_sev, classification
    )
    if message:
        print(message, file=sys.stderr)
    return 1


# ── Scan runners ──────────────────────────────────────────────────────────────


async def _dispatch_scan(
    scan_type: str,
    target: str,
    timeout: int,
    tools: list[str] | None,
    semgrep_cfg: str,
    args: argparse.Namespace,
) -> list[ScanResult] | None:
    """Run one scan type against a single target. Returns None for an unknown type."""
    if scan_type == "sast":
        from argus.tools.sast import run_all_sast, run_bandit, run_eslint_security, run_semgrep

        if tools:
            tasks: list = []
            if "argus-languages" in tools or "native" in tools:
                from argus.tools.code import run_native_languages

                tasks.append(run_native_languages(target))
            if "semgrep" in tools:
                tasks.append(run_semgrep(target, config=semgrep_cfg, timeout=timeout))
            if "bandit" in tools:
                tasks.append(run_bandit(target, timeout=timeout))
            if "eslint" in tools:
                tasks.append(run_eslint_security(target, timeout=timeout))
            return list(await asyncio.gather(*tasks))
        return await run_all_sast(target, semgrep_config=semgrep_cfg, timeout=timeout)

    if scan_type == "code":
        from argus.tools.code import run_native_languages

        return [await run_native_languages(target)]

    if scan_type == "ml":
        from argus.tools.ml import run_ml_scan

        return [await run_ml_scan(target)]

    if scan_type == "malware":
        from argus.tools.malware import run_malware_scan

        return [await run_malware_scan(target)]

    if scan_type == "threats":
        from argus.tools.threat_intel import run_threat_scan

        return [await run_threat_scan(target)]

    if scan_type == "privacy":
        from argus.tools.privacy import run_privacy_scan

        return [await run_privacy_scan(target)]

    if scan_type == "pii":
        from argus.tools.pii import run_pii_scan

        return [await run_pii_scan(target)]

    if scan_type == "pci":
        from argus.tools.pci import run_pci_scan

        return [await run_pci_scan(target)]

    if scan_type == "vibe":
        from argus.vibe_report import run_vibe_scan

        return await run_vibe_scan(target)

    if scan_type == "sca":
        from argus.tools.sca import run_all_sca

        return await run_all_sca(target, timeout=timeout)

    if scan_type == "secrets":
        from argus.tools.secrets import run_all_secrets

        return await run_all_secrets(target, timeout=timeout)

    if scan_type == "iac":
        from argus.tools.iac import run_all_iac, run_checkov

        if getattr(args, "framework", None):
            return [await run_checkov(target, framework=args.framework, timeout=timeout)]
        return await run_all_iac(target, timeout=timeout)

    if scan_type == "terraform":
        from argus.tools.terraform import run_all_terraform

        return await run_all_terraform(target, timeout=timeout, tools=tools)

    if scan_type == "ansible":
        from argus.tools.ansible import run_all_ansible

        return await run_all_ansible(
            target,
            timeout=timeout,
            tools=tools,
            ansible_lint_profile=getattr(args, "profile", "safety"),
        )

    if scan_type == "dast":
        from argus.tools.dast import run_all_dast

        return await run_all_dast(target, timeout=max(timeout, 600))

    if scan_type == "container":
        from argus.tools.iac import run_trivy_image

        return [await run_trivy_image(target, timeout=timeout)]

    if scan_type == "all":
        from argus.tools.iac import run_all_iac
        from argus.tools.malware import run_malware_scan
        from argus.tools.ml import run_ml_scan
        from argus.tools.pci import run_pci_scan
        from argus.tools.sast import run_all_sast
        from argus.tools.sca import run_all_sca
        from argus.tools.secrets import run_all_secrets

        batches = await asyncio.gather(
            run_all_sast(target, timeout=timeout),
            run_all_sca(target, timeout=timeout),
            run_all_secrets(target, timeout=timeout),
            run_all_iac(target, timeout=timeout),
            run_ml_scan(target),
            run_malware_scan(target),
            run_pci_scan(target),
            return_exceptions=True,
        )
        results: list[ScanResult] = []
        for batch in batches:
            if isinstance(batch, list):
                results.extend(batch)
            elif isinstance(batch, ScanResult):
                results.append(batch)
        return results

    from argus.plugins import load_scan_plugins

    plugin = load_scan_plugins().get(scan_type)
    if plugin is not None:
        return await plugin.run(target, args, timeout)

    return None


# Built-in scans that read files. DAST takes a URL, container an image name, and plugin scans
# decide for themselves.
_PATH_SCANS = frozenset(
    {
        "sast", "code", "ml", "malware", "threats", "privacy", "pii", "pci", "vibe",
        "sca", "secrets", "iac", "terraform", "ansible", "all",
    }
)  # fmt: skip


async def _run_scan(args: argparse.Namespace) -> int:
    from argus.cloud_upload import ScanTimer, is_cloud_upload_enabled, upload_scan_report
    from argus.compare import compare_reports, report_from_new_findings_only
    from argus.policy import apply_policy, load_policy, merge_cli_policy

    scan_type = args.scan_type
    if getattr(args, "no_network", False):
        os.environ["ARGUS_NO_NETWORK"] = "1"
    if getattr(args, "registry_check", False):
        os.environ["ARGUS_REGISTRY_CHECK"] = "1"
    timer = ScanTimer()
    timeout = args.timeout
    fmt = args.format
    tools = getattr(args, "tools", None)
    min_sev = getattr(args, "min_severity", "low")
    fail_on = getattr(args, "fail_on", "never")
    out_file = getattr(args, "output", None)

    policy = load_policy(path=getattr(args, "policy", None), start=args.target)
    policy = merge_cli_policy(
        policy,
        fail_on=fail_on if fail_on != "never" else None,
        min_severity=min_sev if min_sev != "low" else None,
        tools=tools,
        semgrep_config=getattr(args, "semgrep_config", None),
    )
    if policy.fail_on != "never":
        fail_on = policy.fail_on
    if policy.min_severity != "low":
        min_sev = policy.min_severity
    if policy.tools and not tools:
        tools = policy.tools
    semgrep_cfg = getattr(args, "semgrep_config", "auto")
    if policy.semgrep_config != "auto":
        semgrep_cfg = policy.semgrep_config

    from argus.pr_scan import merge_results_by_tool, read_paths_file, rebase_finding_paths

    paths_file = getattr(args, "paths_file", None)
    if paths_file:
        try:
            paths = read_paths_file(Path(paths_file))
        except FileNotFoundError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        report_target = f"{args.target} ({len(paths)} path(s))"
        print(
            f"Running {scan_type.upper()} scan on {len(paths)} path(s) from {paths_file}",
            file=sys.stderr,
        )
    else:
        # A path that doesn't exist must not come back as a clean scan ("100/100, looks good").
        if scan_type in _PATH_SCANS and not Path(args.target).exists():
            print(f"Target not found: {args.target}", file=sys.stderr)
            return 2
        paths = [args.target]
        report_target = args.target
        print(f"Running {scan_type.upper()} scan on: {args.target}", file=sys.stderr)

    results: list[ScanResult] = []
    for path in paths:
        batch = await _dispatch_scan(scan_type, path, timeout, tools, semgrep_cfg, args)
        if batch is None:
            print(f"Unknown scan type: {scan_type}", file=sys.stderr)
            return 2
        if paths_file:
            rebase_finding_paths(batch, path, args.target)
        results.extend(batch)

    if paths_file:
        results = merge_results_by_tool(results)

    if scan_type == "all":
        from argus.tools.dast import run_all_dast
        from argus.tools.iac import run_trivy_image

        if getattr(args, "url", None):
            results.extend(await run_all_dast(args.url, timeout=600))
        if getattr(args, "image", None):
            results.append(await run_trivy_image(args.image, timeout=timeout))

    from argus.tools.kev import mark_known_exploited

    await asyncio.to_thread(mark_known_exploited, results)
    report = AggregatedReport(target=report_target, results=results)
    # Severity is filtered for display only (in _emit), so --fail-on sees every finding.
    report_dict = apply_policy(report.to_dict(), policy, filter_severity=False)
    _print_policy_notes(report_dict)

    baseline_path = getattr(args, "baseline", None) or policy.baseline
    if baseline_path:
        baseline_data = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
        diff = compare_reports(baseline_data, report_dict)
        print(
            f"Baseline diff: {diff['summary']['new']} new, "
            f"{diff['summary']['fixed']} fixed, "
            f"{diff['summary']['unchanged']} unchanged.",
            file=sys.stderr,
        )
        if policy.fail_on_new_only:
            report_dict = report_from_new_findings_only(report_dict, baseline_data)
            fail_on = fail_on if fail_on != "never" else "low"

    unavailable = report_dict["summary"]["tools_unavailable"]
    print(completion_line("Scan", report_dict, min_sev), file=sys.stderr)
    if unavailable:
        print(f"Tools not installed (skipped): {', '.join(unavailable)}", file=sys.stderr)
        print("  Run 'argus tools' to see install instructions.", file=sys.stderr)

    should_upload = (getattr(args, "upload", False) or is_cloud_upload_enabled()) and not getattr(
        args, "no_upload", False
    )
    if should_upload:
        try:
            upload_fail_on = fail_on if fail_on != "never" else None
            status = await upload_scan_report(
                report_dict,
                duration_sec=timer.elapsed,
                fail_on=upload_fail_on,
                scan_type=scan_type,
                target=args.target,
                force=getattr(args, "upload", False),
            )
            if status:
                print(f"Cloud upload: {status}", file=sys.stderr)
        except Exception as exc:
            print(f"Cloud upload failed: {exc}", file=sys.stderr)

    return _emit(
        report_dict,
        fmt,
        out_file,
        min_sev,
        fail_on,
        getattr(args, "classification", None),
        include_low_confidence=bool(getattr(args, "fail_on_low_confidence", False))
        or policy.fail_on_low_confidence,
        data_policy=policy.data_policy,
        redact_flag=getattr(args, "redact_pii", None),
        vibe_root=args.target if scan_type == "vibe" else None,
        group_by=getattr(args, "group_by", None),
    )


def _cmd_pr_paths(args: argparse.Namespace) -> int:
    import subprocess

    from argus.pr_scan import format_scope, resolve_pr_scan_scope, write_github_output

    repo = Path(args.repo)
    try:
        scope = resolve_pr_scan_scope(
            repo,
            args.base,
            args.head,
            limit=args.limit,
            full_target=args.full_target,
        )
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.decode(errors="replace").strip() if exc.stderr else str(exc)
        print(f"git diff failed: {detail}", file=sys.stderr)
        return 2

    sys.stdout.write(format_scope(scope))
    if args.output:
        body = "\n".join(scope.paths)
        if body:
            body += "\n"
        Path(args.output).write_text(body, encoding="utf-8")
    if args.github_output:
        write_github_output(Path(args.github_output), scope)
    return 0


def _optional_int(value: str) -> int | None:
    """argparse type that treats an empty string (unset CI output) as None."""
    return int(value) if value.strip() else None


def _cmd_pr_comment(args: argparse.Namespace) -> int:
    import os

    from argus.pr_comment import build_pr_comment, load_sarif_reports

    try:
        report, missing = load_sarif_reports([Path(p) for p in args.sarif])
    except (json.JSONDecodeError, ValueError) as exc:
        print(f"Could not read SARIF: {exc}", file=sys.stderr)
        return 2
    for name in missing:
        print(f"SARIF file not found (skipped): {name}", file=sys.stderr)

    body = build_pr_comment(
        report,
        scope_mode=args.scope_mode,
        changed_count=args.changed_count,
        run_url=args.run_url,
        dashboard_url=args.dashboard_url or os.environ.get("ARGUS_DASHBOARD_URL", "").strip(),
        missing_reports=missing,
        max_suggestions=args.max_suggestions,
    )
    if args.output:
        Path(args.output).write_text(body, encoding="utf-8")
        print(f"PR comment written to: {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(body)
    return 0


async def _run_review(args: argparse.Namespace) -> int:
    """Local code review: secrets + SAST + malware on git-changed files only."""
    from argus.cloud_upload import ScanTimer, is_cloud_upload_enabled, upload_scan_report
    from argus.compare import compare_reports, report_from_new_findings_only
    from argus.policy import apply_policy, load_policy, merge_cli_policy
    from argus.tools.review import review_summary_lines, run_review

    timer = ScanTimer()
    timeout = args.timeout
    fmt = args.format
    tools = getattr(args, "tools", None)
    min_sev = getattr(args, "min_severity", "low")
    fail_on = getattr(args, "fail_on", "never")
    out_file = getattr(args, "output", None)
    staged = bool(getattr(args, "staged", False))
    base = getattr(args, "base", None)

    policy = load_policy(path=getattr(args, "policy", None), start=args.target)
    policy = merge_cli_policy(
        policy,
        fail_on=fail_on if fail_on != "never" else None,
        min_severity=min_sev if min_sev != "low" else None,
        tools=tools,
        semgrep_config=getattr(args, "semgrep_config", None),
    )
    if policy.fail_on != "never":
        fail_on = policy.fail_on
    if policy.min_severity != "low":
        min_sev = policy.min_severity
    semgrep_cfg = getattr(args, "semgrep_config", "auto")
    if policy.semgrep_config != "auto":
        semgrep_cfg = policy.semgrep_config

    mode = "staged" if staged else (f"base={base}" if base else "vs HEAD")
    print(f"Running local REVIEW ({mode}) on: {args.target}", file=sys.stderr)

    report = await run_review(
        args.target,
        staged=staged,
        base=base,
        timeout=timeout,
        semgrep_config=semgrep_cfg,
    )
    for line in review_summary_lines(report):
        print(line, file=sys.stderr)

    # Severity is filtered for display only (in _emit), so --fail-on sees every finding.
    report_dict = apply_policy(report.to_dict(), policy, filter_severity=False)
    _print_policy_notes(report_dict)

    baseline_path = getattr(args, "baseline", None) or policy.baseline
    if baseline_path:
        baseline_data = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
        diff = compare_reports(baseline_data, report_dict)
        print(
            f"Baseline diff: {diff['summary']['new']} new, "
            f"{diff['summary']['fixed']} fixed, "
            f"{diff['summary']['unchanged']} unchanged.",
            file=sys.stderr,
        )
        if policy.fail_on_new_only:
            report_dict = report_from_new_findings_only(report_dict, baseline_data)
            fail_on = fail_on if fail_on != "never" else "low"

    unavailable = report_dict["summary"]["tools_unavailable"]
    print(completion_line("Review", report_dict, min_sev), file=sys.stderr)
    if unavailable:
        print(f"Tools not installed (skipped): {', '.join(unavailable)}", file=sys.stderr)
        print("  Run 'argus tools' to see install instructions.", file=sys.stderr)

    should_upload = (getattr(args, "upload", False) or is_cloud_upload_enabled()) and not getattr(
        args, "no_upload", False
    )
    if should_upload:
        try:
            upload_fail_on = fail_on if fail_on != "never" else None
            status = await upload_scan_report(
                report_dict,
                duration_sec=timer.elapsed,
                fail_on=upload_fail_on,
                scan_type="review",
                target=args.target,
                force=getattr(args, "upload", False),
            )
            if status:
                print(f"Cloud upload: {status}", file=sys.stderr)
        except Exception as exc:
            print(f"Cloud upload failed: {exc}", file=sys.stderr)

    return _emit(
        report_dict,
        fmt,
        out_file,
        min_sev,
        fail_on,
        getattr(args, "classification", None),
        include_low_confidence=bool(getattr(args, "fail_on_low_confidence", False))
        or policy.fail_on_low_confidence,
        data_policy=policy.data_policy,
        redact_flag=getattr(args, "redact_pii", None),
    )


def _cmd_compare(args: argparse.Namespace) -> int:
    from argus.compare import compare_reports

    baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
    current = json.loads(Path(args.current).read_text(encoding="utf-8"))
    diff = compare_reports(baseline, current)

    if args.format == "markdown":
        lines = [
            "# Scan Comparison",
            "",
            f"- **New findings:** {diff['summary']['new']}",
            f"- **Fixed:** {diff['summary']['fixed']}",
            f"- **Unchanged:** {diff['summary']['unchanged']}",
            "",
        ]
        if diff["new"]:
            lines.append("## New findings")
            for f in diff["new"]:
                lines.append(
                    f"- [{f.get('severity')}] {f.get('tool')}: {f.get('title')} "
                    f"({f.get('file')}:{f.get('line', 0)})"
                )
        text = "\n".join(lines)
    else:
        text = json.dumps(diff, indent=2)

    if args.output:
        Path(args.output).write_text(text)
        print(f"Comparison written to: {args.output}", file=sys.stderr)
    else:
        print(text)

    if getattr(args, "fail_on_new", False) and diff["summary"]["new"] > 0:
        return 1
    return 0


def _cmd_tools() -> None:
    """Print a table of all tools and their availability."""
    TOOLS = {
        # tool_name: (category, install_hint)
        "semgrep": ("SAST", "pip install semgrep"),
        "bandit": ("SAST (Python)", "pip install bandit"),
        "flake8": ("SAST (Python)", "pip install flake8 flake8-bandit"),
        "eslint": ("SAST (JS/TS)", "npm install -g eslint eslint-plugin-security"),
        "trivy": (
            "SCA / IaC / Container",
            "brew install trivy  OR  see aquasecurity.github.io/trivy",
        ),
        "safety": ("SCA (Python)", "pip install safety"),
        "pip-audit": ("SCA (Python)", "pip install pip-audit"),
        "npm": ("SCA (Node.js)", "Install Node.js from nodejs.org"),
        "govulncheck": ("SCA (Go)", "go install golang.org/x/vuln/cmd/govulncheck@v1.10.0"),
        "composer": (
            "SCA (PHP)",
            "Download Composer 2.11.3 from https://getcomposer.org/download/",
        ),
        "gitleaks": ("Secrets", "brew install gitleaks"),
        "detect-secrets": ("Secrets", "pip install detect-secrets"),
        "trufflehog": ("Secrets", "brew install trufflehog"),
        "checkov": ("IaC / Terraform / Ansible", "pip install checkov"),
        "terrascan": ("IaC", "brew install terrascan"),
        "tfsec": ("Terraform", "brew install tfsec"),
        "tflint": ("Terraform", "brew install tflint"),
        "terraform": ("Terraform validate", "brew install terraform"),
        "kics": ("IaC / Terraform / Ansible", "brew install kics"),
        "ansible-lint": ("Ansible", "pip install ansible-lint"),
        "nikto": ("DAST", "brew install nikto"),
        "docker": ("DAST (ZAP) / Container", "Install Docker Desktop"),
    }

    use_color = _supports_color()
    green = "\033[32m" if use_color else ""
    red = "\033[31m" if use_color else ""
    reset = _RESET if use_color else ""
    bold = _BOLD if use_color else ""

    print(f"\n{bold}Built-in (always available){reset}\n")
    print(
        f"  {green}✔{reset}  {'argus-languages':<20} Multi-language code (Java, PHP, Terraform, Ansible, …)"
    )
    print("       pip install argus-languages   or   argus scan code <path>")
    print(
        f"  {green}✔{reset}  {'argus-ml':<20} AI/ML & LLM pipeline security (model load, API keys, prompts)"
    )
    print("       argus scan ml <path>   (included in argus scan all)")

    installed, missing = [], []
    for tool, (category, hint) in TOOLS.items():
        if is_tool_available(tool):
            installed.append((tool, category))
        else:
            missing.append((tool, category, hint))

    print(f"\n{bold}Installed ({len(installed)}/{len(TOOLS)}){reset}\n")
    for tool, cat in installed:
        print(f"  {green}✔{reset}  {tool:<20} {cat}")

    if missing:
        print(f"\n{bold}Not installed{reset}\n")
        for tool, cat, hint in missing:
            print(f"  {red}✘{reset}  {tool:<20} {cat}")
            print(f"       install: {hint}")

    print()


# ── Entry point ───────────────────────────────────────────────────────────────


def _run_with_artifact_policy(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
    run: Callable[[argparse.Namespace], Coroutine[object, object, int]],
) -> int:
    """Run a scan, keeping temp files in a private directory when asked to (#60)."""
    no_persist = getattr(args, "no_persist", False)
    artifacts_dir = getattr(args, "artifacts_dir", None)
    if no_persist and getattr(args, "output", None):
        parser.error("--no-persist cannot be combined with --output; the report goes to stdout")
    if not (no_persist or artifacts_dir):
        return asyncio.run(run(args))

    from argus.artifacts import private_temp_dir

    with private_temp_dir(artifacts_dir):
        return asyncio.run(run(args))


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.version:
        from argus import __version__

        print(f"argus-scan {__version__}")
        return 0

    if args.command is None:
        parser.print_help()
        return 0

    if args.command == "tools":
        _cmd_tools()
        return 0

    if args.command == "mcp":
        if getattr(args, "config", False):
            _print_mcp_config()
            return 0
        # Start the MCP server
        from argus.server import run as run_server

        run_server()
        return 0

    if args.command == "ci":
        if getattr(args, "ci_command", None) is None:
            parser.parse_args(["ci", "--help"])
            return 0
        if args.ci_command == "pr-paths":
            return _cmd_pr_paths(args)
        if args.ci_command == "pr-comment":
            return _cmd_pr_comment(args)
        print(f"Unknown ci command: {args.ci_command}", file=sys.stderr)
        return 2

    if args.command == "compare":
        return _cmd_compare(args)

    if args.command == "unit-test":
        return _cmd_unit_test(args)

    if args.command == "fix":
        if getattr(args, "fix_command", None) == "rls":
            return _cmd_fix_rls(args)
        parser.parse_args(["fix", "--help"])
        return 0

    if args.command == "review":
        return _run_with_artifact_policy(parser, args, _run_review)

    if args.command == "scan":
        if args.scan_type is None:
            parser.parse_args(["scan", "--help"])
            return 0
        return _run_with_artifact_policy(parser, args, _run_scan)

    parser.print_help()
    return 0


def _cmd_unit_test(args: argparse.Namespace) -> int:
    from argus.unit_test_report import format_tests_markdown, run_unit_test_scan, tests_summary

    target = args.target
    if not Path(target).exists():
        print(f"Not found: {target}", file=sys.stderr)
        return 2
    print(f"Checking tests in: {target}", file=sys.stderr)
    results = asyncio.run(run_unit_test_scan(target))
    report = AggregatedReport(target=target, results=results).to_dict()
    summary = tests_summary(report, target)
    if args.format == "json":
        text = json.dumps({**report, "testing": summary}, indent=2)
    else:
        text = format_tests_markdown(summary, target)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"Report written to: {args.output}", file=sys.stderr)
    else:
        print(text)
    score = summary["score"]
    if args.fail_under is not None and score is not None and score < args.fail_under:
        print(f"Failed: testing score {score} is below {args.fail_under}", file=sys.stderr)
        return 1
    return 0


def _cmd_fix_rls(args: argparse.Namespace) -> int:
    from argus.remediation.supabase_rls import migration_path, migration_sql, plan

    target = Path(args.target)
    if not target.exists():
        print(f"Not found: {target}", file=sys.stderr)
        return 2
    plans = plan(target)
    if not plans:
        print(
            "Every public Supabase table already has Row Level Security. Nothing to fix.",
            file=sys.stderr,
        )
        return 0
    sql = migration_sql(plans)
    owners = sum(1 for p in plans if p.owner and not p.has_policies)
    print(
        f"{len(plans)} table(s) without Row Level Security; owner-only policies for {owners}.",
        file=sys.stderr,
    )

    dest: Path | None = Path(args.output) if args.output else None
    if args.write and dest is None:
        dest = migration_path(target)
        if dest is None:
            print(
                "No supabase/ folder here, so there's no migrations folder to write to. "
                "Use --output FILE, or run it from your project root.",
                file=sys.stderr,
            )
            return 2
    if dest is None:
        print(sql)
        hint = migration_path(target)
        where = f" ({hint.parent.as_posix()}/…)" if hint else ""
        print(
            f"Preview only. Add --write to save it as a new migration{where}, review it, "
            "then apply it with `supabase db push`.",
            file=sys.stderr,
        )
        return 0
    if dest.exists():
        print(f"{dest} already exists; not overwriting it.", file=sys.stderr)
        return 2
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(sql, encoding="utf-8")
    print(f"Wrote {dest}. Review it, then apply it with `supabase db push`.", file=sys.stderr)
    return 0


def _print_mcp_config() -> None:
    print(
        "{\n"
        '  "mcpServers": {\n'
        '    "argus": {\n'
        '      "command": "argus",\n'
        '      "args": ["mcp"],\n'
        '      "env": {\n'
        '        "ARGUS_API_URL": "http://localhost:4000/v1",\n'
        '        "ARGUS_API_KEY": "arg_live_PASTE_YOUR_KEY"\n'
        "      }\n"
        "    }\n"
        "  }\n"
        "}"
    )


def run() -> None:
    """Synchronous entry point (called by pip-installed script)."""
    sys.exit(main())


def run_mcp() -> None:
    """Entry point for `argus-mcp` — start MCP server directly."""
    from argus.server import run as run_server

    run_server()


if __name__ == "__main__":
    sys.exit(main())
