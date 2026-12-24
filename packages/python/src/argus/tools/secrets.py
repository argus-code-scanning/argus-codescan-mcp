"""Secret scanning tool runners.

Integrates: Gitleaks, detect-secrets, TruffleHog.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import tempfile
from pathlib import Path

from argus.models import Finding, ScanResult, ScanType, Severity
from argus.remediation.secrets import format_fix_guidance
from argus.utils import (
    SKIP_SCAN_DIRS,
    collect_scan_results,
    is_tool_available,
    parse_json_output,
    run_command,
)

logger = logging.getLogger(__name__)


async def run_gitleaks(
    target: str,
    timeout: int = 120,
    extra_args: list[str] | None = None,
) -> ScanResult:
    """Run Gitleaks for secret detection in source code."""
    result = ScanResult(tool="gitleaks", scan_type=ScanType.SECRETS, target=target)

    if not is_tool_available("gitleaks"):
        result.tool_available = False
        result.errors.append(
            "gitleaks is not installed. See https://github.com/gitleaks/gitleaks#installing"
        )
        return result

    target_path = Path(target)
    # Determine if this is a git repo or a plain directory
    is_git = (target_path / ".git").exists()
    subcommand = "detect" if is_git else "detect"

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as report_file:
        report_path = report_file.name

    cmd = [
        "gitleaks",
        subcommand,
        "--source",
        target,
        "--report-format",
        "json",
        "--report-path",
        report_path,
        "--exit-code",
        "0",
        "--no-banner",
    ]
    if not is_git:
        cmd.append("--no-git")
    if extra_args:
        cmd.extend(extra_args)

    try:
        code, stdout, stderr = await run_command(cmd, timeout=timeout)
        result.raw_output = stdout
        try:
            report_text = Path(report_path).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            result.errors.append(f"Failed to read gitleaks report: {exc}")
            return result
    finally:
        Path(report_path).unlink(missing_ok=True)

    data = parse_json_output(report_text)
    if not isinstance(data, list):
        if code > 0:
            result.errors.append(f"gitleaks error (exit {code}): {stderr[:400]}")
        return result

    for leak in data:
        finding = Finding(
            title=leak.get("RuleID", leak.get("rule", "secret-detected")),
            severity=Severity.HIGH,
            scan_type=ScanType.SECRETS,
            tool="gitleaks",
            file=leak.get("File", leak.get("file", "")),
            line=leak.get("StartLine", leak.get("line", 0)),
            description=leak.get("Description", leak.get("description", "")),
            rule_id=leak.get("RuleID", ""),
            raw=leak,
        )
        # Never derive the description from Match/Secret: they hold the secret value.
        finding.description = (
            finding.description or f"Potential secret matched rule: {finding.rule_id}"
        )
        finding.fix_guidance = format_fix_guidance(finding.rule_id, finding.title, "gitleaks")
        result.findings.append(finding)

    return result


# Vendored and generated folders skipped when detect-secrets has to walk every file.
_DETECT_SECRETS_SKIP = r"(^|/)(" + "|".join(re.escape(d) for d in sorted(SKIP_SCAN_DIRS)) + r")/"


def _git_root(path: Path) -> Path | None:
    """Return the closest folder at or above *path* that holds a .git entry."""
    for candidate in (path, *path.parents):
        if (candidate / ".git").exists():
            return candidate
    return None


def _detect_secrets_invocation(target: str) -> tuple[str | None, str, bool]:
    """Return (cwd, path argument, scan all files) for running detect-secrets on *target*.

    For a folder, detect-secrets scans only the files that git tracks, and it asks git
    from the current working directory, matching paths relative to that directory.
    A target outside the current repository, a subfolder of a repository, or a folder
    that is not in git therefore produced no findings. Run it from the target's git
    root with a relative path instead, and walk every file when there is no repository.
    """
    path = Path(target).resolve()
    if not path.exists():
        return None, target, False
    folder = path if path.is_dir() else path.parent
    root = _git_root(folder)
    if root is None:
        return str(folder), "." if path.is_dir() else path.name, path.is_dir()
    rel = path.relative_to(root).as_posix()
    return str(root), rel or ".", False


def _detect_secrets_display_path(target: str, cwd: str | None, reported: str) -> str:
    """Turn a path detect-secrets reports (relative to *cwd*) into one under *target*."""
    if cwd is None:
        return reported
    absolute = (Path(cwd) / reported).resolve()
    base = Path(target).resolve()
    if base.is_file():
        return target
    try:
        rel = absolute.relative_to(base)
    except ValueError:
        return reported
    return os.path.normpath(os.path.join(target, rel))


async def run_detect_secrets(
    target: str,
    timeout: int = 120,
    extra_args: list[str] | None = None,
) -> ScanResult:
    """Run detect-secrets for secret detection."""
    result = ScanResult(tool="detect-secrets", scan_type=ScanType.SECRETS, target=target)

    if not is_tool_available("detect-secrets"):
        result.tool_available = False
        result.errors.append(
            "detect-secrets is not installed. Install with: pip install detect-secrets"
        )
        return result

    cwd, scan_path, all_files = _detect_secrets_invocation(target)
    cmd = ["detect-secrets", "scan", scan_path]
    if all_files:
        cmd.extend(["--all-files", "--exclude-files", _DETECT_SECRETS_SKIP])
    if extra_args:
        cmd.extend(extra_args)

    code, stdout, stderr = await run_command(cmd, cwd=cwd, timeout=timeout)
    result.raw_output = stdout

    data = parse_json_output(stdout)
    if not data:
        if stderr:
            result.errors.append(f"detect-secrets error: {stderr[:400]}")
        return result

    plugin_map = {
        "ArtifactoryDetector": "Artifactory Credentials",
        "AWSKeyDetector": "AWS Key",
        "AzureStorageKeyDetector": "Azure Storage Key",
        "BasicAuthDetector": "Basic Auth Credentials",
        "CloudantDetector": "Cloudant Credentials",
        "GitHubTokenDetector": "GitHub Token",
        "HexHighEntropyString": "High Entropy Hex String",
        "IbmCloudIamDetector": "IBM Cloud IAM Key",
        "IbmCosHmacDetector": "IBM COS HMAC Credentials",
        "JwtTokenDetector": "JWT Token",
        "KeywordDetector": "Keyword Secret",
        "MailchimpDetector": "Mailchimp API Key",
        "NpmDetector": "NPM Token",
        "PrivateKeyDetector": "Private Key",
        "SendGridDetector": "SendGrid API Key",
        "SlackDetector": "Slack Token",
        "SoftlayerDetector": "Softlayer Credentials",
        "SquareOAuthDetector": "Square OAuth Token",
        "StripeDetector": "Stripe API Key",
        "TwilioKeyDetector": "Twilio API Key",
    }

    for file_path, secrets_list in data.get("results", {}).items():
        for secret in secrets_list:
            detector = secret.get("type", "UnknownDetector")
            description = plugin_map.get(detector, detector)

            finding = Finding(
                title=description,
                severity=Severity.HIGH,
                scan_type=ScanType.SECRETS,
                tool="detect-secrets",
                file=_detect_secrets_display_path(target, cwd, file_path),
                line=secret.get("line_number", 0),
                description=f"Potential {description} found",
                rule_id=detector,
                fix_guidance=format_fix_guidance(detector, description, "detect-secrets"),
                raw=secret,
            )
            result.findings.append(finding)

    return result


async def run_trufflehog(
    target: str,
    timeout: int = 180,
    extra_args: list[str] | None = None,
) -> ScanResult:
    """Run TruffleHog for secret detection."""
    result = ScanResult(tool="trufflehog", scan_type=ScanType.SECRETS, target=target)

    if not is_tool_available("trufflehog"):
        result.tool_available = False
        result.errors.append(
            "trufflehog is not installed. See https://github.com/trufflesecurity/trufflehog#installation"
        )
        return result

    target_path = Path(target)
    is_git = (target_path / ".git").exists()
    scheme = "git" if is_git else "filesystem"

    cmd = [
        "trufflehog",
        scheme,
        f"file://{target}" if scheme == "filesystem" else target,
        "--json",
        "--no-update",
    ]
    if extra_args:
        cmd.extend(extra_args)

    code, stdout, stderr = await run_command(cmd, timeout=timeout)
    result.raw_output = stdout

    # TruffleHog outputs newline-delimited JSON
    for line in stdout.strip().splitlines():
        item = parse_json_output(line)
        if not item or not isinstance(item, dict):
            continue

        source_meta = item.get("SourceMetadata", {}).get("Data", {})
        file_info = source_meta.get("Filesystem", {}) or source_meta.get("Git", {}) or {}
        detector = item.get("DetectorName", "trufflehog-secret")
        finding = Finding(
            title=detector,
            severity=Severity.CRITICAL,
            scan_type=ScanType.SECRETS,
            tool="trufflehog",
            file=file_info.get("file", file_info.get("filename", "")),
            line=file_info.get("line", 0),
            description=f"Verified={item.get('Verified', False)}: {detector} secret detected",
            rule_id=detector,
            fix_guidance=format_fix_guidance(detector, detector, "trufflehog"),
            raw=item,
        )
        # Upgrade severity if verified
        if item.get("Verified"):
            finding.severity = Severity.CRITICAL
        result.findings.append(finding)

    return result


async def run_all_secrets(
    target: str,
    timeout: int = 180,
) -> list[ScanResult]:
    """Run all available secret scanning tools."""
    tasks = [
        run_gitleaks(target, timeout=timeout),
        run_detect_secrets(target, timeout=timeout),
        run_trufflehog(target, timeout=timeout),
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    return collect_scan_results(results, label="Secret scanner")
