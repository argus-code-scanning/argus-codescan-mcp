"""MCP server exposing security scanning tools.

This server implements the Model Context Protocol (MCP) and exposes
security scanning capabilities (SAST, DAST, SCA, Secrets, IaC) as
MCP tools that AI assistants can call.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import jsonschema
import mcp.server.stdio
import mcp.types as types
from mcp.server import NotificationOptions, Server
from mcp.server.lowlevel.server import ServerRequestContext
from mcp.server.models import InitializationOptions
from mcp.shared.exceptions import MCPError

from argus.cloud_upload import ScanTimer, upload_scan_report
from argus.models import AggregatedReport
from argus.resources import RESOURCE_DEFINITIONS, read_resource_json
from argus.tools.ansible import (
    run_all_ansible,
)
from argus.tools.dast import run_all_dast, run_nikto, run_zap_baseline
from argus.tools.fix import apply_finding_fix
from argus.tools.iac import (
    run_all_iac,
    run_checkov,
    run_terrascan,
    run_trivy_config,
    run_trivy_image,
)
from argus.tools.malware import run_malware_scan, run_malware_triage
from argus.tools.ml import run_ml_scan
from argus.tools.pci import run_pci_scan
from argus.tools.pii import run_pii_scan
from argus.tools.privacy import run_privacy_scan
from argus.tools.review import review_summary_lines, run_review
from argus.tools.sast import (
    run_all_sast,
    run_bandit,
    run_eslint_security,
    run_semgrep,
)
from argus.tools.sca import (
    run_all_sca,
    run_composer_audit,
    run_govulncheck,
    run_npm_audit,
    run_pip_audit,
    run_safety,
    run_trivy_fs,
)
from argus.tools.secrets import (
    run_all_secrets,
    run_detect_secrets,
    run_gitleaks,
    run_trufflehog,
)
from argus.tools.terraform import (
    run_all_terraform,
    run_checkov_terraform,
    run_kics_terraform,
    run_terraform_validate,
    run_tflint,
    run_tfsec,
)
from argus.utils import (
    collect_scan_results,
    format_markdown_report,
    is_tool_available,
    with_skipped_note,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Tool definitions
# ---------------------------------------------------------------------------


async def list_resources() -> list[types.Resource]:
    """Advertise static documentation resources without scanning the filesystem."""
    return [
        types.Resource(
            uri=uri,
            name=name,
            description=description,
            mime_type="application/json",
        )
        for uri, name, description in RESOURCE_DEFINITIONS
    ]


async def read_resource(uri: str) -> list[types.TextResourceContents]:
    """Read a documented Argus resource, rejecting unrecognised URIs."""
    return [
        types.TextResourceContents(
            uri=uri, text=read_resource_json(uri), mime_type="application/json"
        )
    ]


_SUMMARY_OPTION = {
    "type": "boolean",
    "description": (
        "Group findings by rule (severity, count, top files, fix) instead "
        "of listing each one. JSON adds a rule_groups list. Default: false"
    ),
    "default": False,
}


def _with_summary_option(tools: list[types.Tool]) -> list[types.Tool]:
    """Give the scan tools the `summary` option (#385).

    scan_vibe is left out: it already returns its own summary (score, verdict,
    fix prompts).
    """
    for tool in tools:
        if tool.name.startswith("scan_") and tool.name != "scan_vibe":
            tool.input_schema["properties"]["summary"] = dict(_SUMMARY_OPTION)
    return tools


async def list_tools() -> list[types.Tool]:
    return _with_summary_option(_tool_list())


def _tool_list() -> list[types.Tool]:
    return [
        types.Tool(
            name="scan_sast",
            description=(
                "Run Static Application Security Testing (SAST) on source code. "
                "Detects vulnerabilities in code logic, insecure functions, injection flaws, "
                "hardcoded credentials, and more. Supports Python (Bandit, Semgrep), "
                "JavaScript/TypeScript (ESLint security), and all languages via Semgrep."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Absolute path to file or directory to scan",
                    },
                    "tools": {
                        "type": "array",
                        "items": {"type": "string", "enum": ["semgrep", "bandit", "eslint"]},
                        "description": "Specific tools to run (default: all applicable)",
                    },
                    "semgrep_config": {
                        "type": "string",
                        "description": "Semgrep ruleset config (default: 'auto'). Examples: 'auto', 'p/owasp-top-ten', 'p/python', 'p/javascript'",
                        "default": "auto",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Timeout in seconds per tool (default: 300)",
                        "default": 300,
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json", "sarif"],
                        "description": "Output format (default: markdown)",
                        "default": "markdown",
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "never"],
                        "description": "Severity threshold that marks an uploaded scan as failed",
                    },
                },
                "required": ["target"],
            },
        ),
        types.Tool(
            name="scan_dast",
            description=(
                "Run Dynamic Application Security Testing (DAST) against a live web application URL. "
                "Detects XSS, SQL injection, CSRF, insecure headers, and other runtime vulnerabilities. "
                "Uses OWASP ZAP (via Docker or local install) and Nikto. "
                "The target URL must be a running application."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target_url": {
                        "type": "string",
                        "description": "URL of the running web application to scan (e.g. http://localhost:3000)",
                    },
                    "tools": {
                        "type": "array",
                        "items": {"type": "string", "enum": ["zap", "nikto"]},
                        "description": "Specific tools to run (default: all available)",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Timeout in seconds (default: 600 for DAST scans)",
                        "default": 600,
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "never"],
                        "description": "Severity threshold that marks an uploaded scan as failed",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json", "sarif"],
                        "description": "Output format (default: markdown)",
                        "default": "markdown",
                    },
                },
                "required": ["target_url"],
            },
        ),
        types.Tool(
            name="scan_sca",
            description=(
                "Run Software Composition Analysis (SCA) to detect vulnerabilities in "
                "third-party dependencies and open-source libraries. Checks requirements.txt, "
                "pyproject.toml, package-lock.json, go.mod, composer.lock, etc. Uses Trivy, Safety, "
                "pip-audit, npm audit (runtime vs dev), govulncheck (call-graph reachability) "
                "and composer audit."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to project directory or dependency file",
                    },
                    "tools": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": [
                                "trivy",
                                "safety",
                                "pip-audit",
                                "npm-audit",
                                "govulncheck",
                                "composer-audit",
                            ],
                        },
                        "description": "Specific tools to run (default: all applicable)",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Timeout in seconds (default: 300)",
                        "default": 300,
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "never"],
                        "description": "Severity threshold that marks an uploaded scan as failed",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json", "sarif"],
                        "description": "Output format (default: markdown)",
                        "default": "markdown",
                    },
                },
                "required": ["target"],
            },
        ),
        types.Tool(
            name="scan_secrets",
            description=(
                "Scan source code for leaked secrets, API keys, passwords, tokens, and credentials. "
                "Uses Gitleaks, detect-secrets, and TruffleHog. Works on both git repos and plain directories."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to directory or git repository to scan",
                    },
                    "tools": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": ["gitleaks", "detect-secrets", "trufflehog"],
                        },
                        "description": "Specific tools to run (default: all available)",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Timeout in seconds (default: 180)",
                        "default": 180,
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "never"],
                        "description": "Severity threshold that marks an uploaded scan as failed",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json", "sarif"],
                        "description": "Output format (default: markdown)",
                        "default": "markdown",
                    },
                },
                "required": ["target"],
            },
        ),
        types.Tool(
            name="scan_iac",
            description=(
                "Scan Infrastructure-as-Code files for security misconfigurations. "
                "Supports Terraform, CloudFormation, Kubernetes, Dockerfile, Helm, Ansible, and ARM templates. "
                "Uses Checkov, Trivy config scan, and Terrascan."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to IaC file or directory",
                    },
                    "framework": {
                        "type": "string",
                        "description": "IaC framework: terraform, cloudformation, kubernetes, dockerfile, helm, ansible (default: auto-detect)",
                    },
                    "tools": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": ["checkov", "trivy-config", "terrascan"],
                        },
                        "description": "Specific tools to run (default: all available)",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Timeout in seconds (default: 300)",
                        "default": 300,
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "never"],
                        "description": "Severity threshold that marks an uploaded scan as failed",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json", "sarif"],
                        "description": "Output format (default: markdown)",
                        "default": "markdown",
                    },
                },
                "required": ["target"],
            },
        ),
        types.Tool(
            name="scan_container",
            description=(
                "Scan a container image for OS package vulnerabilities, CVEs, and misconfigurations. "
                "Uses Trivy image scan. Supports Docker Hub images, local images, and registry images."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "image": {
                        "type": "string",
                        "description": "Container image name (e.g. nginx:latest, myapp:1.0, ghcr.io/org/image:tag)",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Timeout in seconds (default: 300)",
                        "default": 300,
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "never"],
                        "description": "Severity threshold that marks an uploaded scan as failed",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json", "sarif"],
                        "description": "Output format (default: markdown)",
                        "default": "markdown",
                    },
                },
                "required": ["image"],
            },
        ),
        types.Tool(
            name="scan_terraform",
            description=(
                "Run a comprehensive security scan on Terraform infrastructure code (.tf files). "
                "Detects misconfigurations such as public S3 buckets, unencrypted volumes, "
                "overly permissive IAM policies, missing logging, insecure security group rules, "
                "and hardcoded secrets. Uses tfsec, tflint, terraform validate, KICS, and Checkov."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to Terraform directory or .tf file",
                    },
                    "tools": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": ["tfsec", "tflint", "terraform-validate", "kics", "checkov"],
                        },
                        "description": "Specific tools to run (default: all available)",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Timeout in seconds per tool (default: 300)",
                        "default": 300,
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "never"],
                        "description": "Severity threshold that marks an uploaded scan as failed",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json", "sarif"],
                        "description": "Output format (default: markdown)",
                        "default": "markdown",
                    },
                },
                "required": ["target"],
            },
        ),
        types.Tool(
            name="scan_ansible",
            description=(
                "Run a security scan on Ansible playbooks, roles, and collections. "
                "Detects hardcoded passwords, missing no_log on sensitive tasks, insecure shell usage, "
                "risky file permissions, unvaulted secrets, TLS and package signatures turned "
                "off, curl | sh, unpinned Galaxy roles. Built-in checks always run (nothing to "
                "install); ansible-lint, KICS and Checkov are added when installed."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to Ansible playbook, role directory, or project root",
                    },
                    "tools": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": ["builtin", "ansible-lint", "kics", "checkov"],
                        },
                        "description": "Specific tools to run (default: all available)",
                    },
                    "ansible_lint_profile": {
                        "type": "string",
                        "enum": ["min", "basic", "moderate", "safety", "shared", "production"],
                        "description": "ansible-lint strictness profile (default: safety)",
                        "default": "safety",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Timeout in seconds per tool (default: 300)",
                        "default": 300,
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "never"],
                        "description": "Severity threshold that marks an uploaded scan as failed",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json", "sarif"],
                        "description": "Output format (default: markdown)",
                        "default": "markdown",
                    },
                },
                "required": ["target"],
            },
        ),
        types.Tool(
            name="scan_ml",
            description=(
                "Scan AI/ML code and LLM pipelines for security issues: unsafe model deserialization "
                "(pickle, torch.load, joblib), hardcoded LLM API keys, trust_remote_code, prompt injection "
                "patterns, and insecure model serving. Built-in rules — no extra tools required."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to ML project directory or file",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json", "sarif"],
                        "description": "Output format (default: markdown)",
                        "default": "markdown",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Reserved for future external ML scanners (default: 300)",
                        "default": 300,
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "never"],
                        "description": "Severity threshold that marks an uploaded scan as failed",
                    },
                },
                "required": ["target"],
            },
        ),
        types.Tool(
            name="scan_threats",
            description=(
                "Match the repository against known indicators of compromise (IOCs): URLs, "
                "domains, IPs and file hashes from abuse.ch ThreatFox / URLhaus / MalwareBazaar "
                "(needs ARGUS_ABUSECH_AUTH_KEY, free) and a local .argus/iocs.txt. Matching is "
                "local; repository content is never uploaded."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to project directory or file",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json", "sarif"],
                        "description": "Output format (default: markdown)",
                        "default": "markdown",
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "never"],
                        "description": "Report a failing status at or above this severity",
                    },
                },
                "required": ["target"],
            },
        ),
        types.Tool(
            name="scan_malware",
            description=(
                "Scan source and scripts for malware / backdoor / crypto-miner heuristics: "
                "XMRig and stratum mining, reverse shells, PowerShell download cradles, "
                "BAT/CMD droppers, PHP/JSP web shells, persistence (Run keys, schtasks), "
                "and LOLBin abuse (mshta, regsvr32). Built-in static rules — not antivirus."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to project directory or file",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json", "sarif"],
                        "description": "Output format (default: markdown)",
                        "default": "markdown",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Reserved for future external malware scanners (default: 300)",
                        "default": 300,
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "never"],
                        "description": (
                            "Severity threshold that marks the cloud-uploaded scan as failed "
                            "(default: ARGUS_FAIL_ON env var, else 'high')"
                        ),
                    },
                },
                "required": ["target"],
            },
        ),
        types.Tool(
            name="triage_malware",
            description=(
                "Run static malware heuristics and return bounded, redacted evidence snippets, "
                "safe text-only decoding, package context, and a structured prompt for an AI "
                "client to assess as malicious, suspicious, or benign. Never executes files or "
                "calls a model."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to project directory or file",
                    },
                    "max_files": {
                        "type": "integer",
                        "description": "Maximum finding files to include (default: 10, maximum: 50)",
                        "default": 10,
                        "minimum": 1,
                        "maximum": 50,
                    },
                },
                "required": ["target"],
            },
        ),
        types.Tool(
            name="scan_privacy",
            description=(
                "GDPR / CCPA style code patterns: third-party trackers and whether a consent "
                "mechanism exists, user/account endpoints without data deletion or export, "
                "Prisma models with personal data and no retention field, PII in logs and "
                "monitoring tools, fingerprinting, and storage in non-EU regions. Built-in. "
                "This finds code patterns, not legal compliance: say so in your summary."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to project directory or file",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json", "sarif"],
                        "default": "markdown",
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "never"],
                    },
                },
                "required": ["target"],
            },
        ),
        types.Tool(
            name="scan_vibe",
            description=(
                "Launch check for apps built with AI tools (Cursor, Claude Code, Lovable, Bolt, "
                "v0, Replit): Supabase tables without RLS and policies of (true), open Firebase "
                "rules, secret keys in NEXT_PUBLIC_/VITE_ variables or browser code, routes and "
                "server actions that change data without an auth check, plus secrets, security "
                "headers, rate limiting, hallucinated packages and cookies. Returns a 0-100 "
                "score, a verdict, a plain explanation per finding and a fix prompt with secret "
                "values masked. Built-in, nothing to install. Use it before someone launches an "
                "app; then fix the items from the top, and never echo key values back."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to the app's project directory",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json"],
                        "description": "Output format (default: markdown)",
                        "default": "markdown",
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "never"],
                        "description": "Severity threshold that marks an uploaded scan as failed",
                    },
                },
                "required": ["target"],
            },
        ),
        types.Tool(
            name="check_unit_tests",
            description=(
                "Is the app tested? Reads the project (runs nothing) and reports a 0-100 testing "
                "score: no test runner or no tests, the placeholder npm test script, routes, "
                "server actions and endpoints that change data with no test, tests with no "
                "assertions, .only / .skip left in, CI that never runs tests, and no end-to-end "
                "test for login or checkout. Each item comes with a prompt that writes the "
                "tests. CLI: argus unit-test ."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Path to the project directory"},
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json"],
                        "default": "markdown",
                    },
                },
                "required": ["target"],
            },
        ),
        types.Tool(
            name="scan_pii",
            description=(
                "Scan for personal data (PII): real-looking emails, phone numbers, US SSNs, UK "
                "National Insurance numbers, names and street addresses hardcoded in code, "
                "config and fixtures (JSON/YAML/CSV/.env/SQL), PII written to logs, and "
                "Luhn-valid card numbers. Example/test values are ignored. Built-in rules. "
                "Don't repeat the personal data itself in your summary."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to project directory or file",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json", "sarif"],
                        "description": "Output format (default: markdown)",
                        "default": "markdown",
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "never"],
                        "description": "Severity threshold that marks an uploaded scan as failed",
                    },
                },
                "required": ["target"],
            },
        ),
        types.Tool(
            name="scan_pci",
            description=(
                "Scan source for PCI-DSS cardholder-data exposure heuristics: CVV/CVC stored "
                "after authorization, card numbers written to logs or console, Luhn-valid card "
                "numbers hardcoded in source, and card data sent over non-TLS http:// URLs."
                " Built-in static rules — not a QSA assessment."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to project directory or file",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json", "sarif"],
                        "description": "Output format (default: markdown)",
                        "default": "markdown",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Reserved for future external PCI scanners (default: 300)",
                        "default": 300,
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "never"],
                        "description": (
                            "Severity threshold that marks the cloud-uploaded scan as failed "
                            "(default: ARGUS_FAIL_ON env var, else 'high')"
                        ),
                    },
                },
                "required": ["target"],
            },
        ),
        types.Tool(
            name="review_code",
            description=(
                "Local code review: scan only git-changed (or staged) files with secrets, "
                "SAST, and malware heuristics. Use this instead of scan_all when the user "
                "wants a fast review of their working-tree diff before commit or push. "
                "Does not post PR comments and does not modify files."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to a git repository (default workspace root)",
                    },
                    "staged": {
                        "type": "boolean",
                        "description": "If true, only review staged files (git diff --cached)",
                        "default": False,
                    },
                    "base": {
                        "type": "string",
                        "description": (
                            "Optional git ref to diff against (e.g. main, origin/main). "
                            "Also includes local uncommitted changes."
                        ),
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json", "sarif"],
                        "description": "Output format (default: markdown)",
                        "default": "markdown",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Timeout in seconds per tool (default: 300)",
                        "default": 300,
                    },
                    "semgrep_config": {
                        "type": "string",
                        "description": "Semgrep config for the SAST pass (default: auto)",
                        "default": "auto",
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "never"],
                        "description": "Severity threshold that marks an uploaded scan as failed",
                    },
                },
                "required": ["target"],
            },
        ),
        types.Tool(
            name="scan_all",
            description=(
                "Run a comprehensive security scan combining SAST, SCA, secret scanning, IaC checks, "
                "AI/ML pipeline rules, malware heuristics and PCI-DSS cardholder-data rules on a code "
                "directory. Optionally include DAST if a URL is provided. "
                "Returns an aggregated report with findings from all tools."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to project directory to scan",
                    },
                    "target_url": {
                        "type": "string",
                        "description": "Optional: URL of running app for DAST scan",
                    },
                    "container_image": {
                        "type": "string",
                        "description": "Optional: container image name for image scan",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Timeout in seconds per tool (default: 300)",
                        "default": 300,
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json", "sarif"],
                        "description": "Output format (default: markdown)",
                        "default": "markdown",
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "never"],
                        "description": "Severity threshold that marks an uploaded scan as failed",
                    },
                },
                "required": ["target"],
            },
        ),
        types.Tool(
            name="check_tools",
            description=(
                "Check which security scanning tools are installed and available on the system. "
                "Returns availability status and installation instructions for any missing tools."
            ),
            input_schema={
                "type": "object",
                "properties": {},
            },
        ),
        types.Tool(
            name="explain_finding",
            description=(
                "Explain a supplied security finding with CWE reference links, remediation "
                "guidance and a reusable review prompt. Secret findings include rotation "
                "checklists. Optional snippet text comes from the caller; no files are read, "
                "no fixes are applied and no external services are called."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "finding": {
                        "type": "object",
                        "description": "Finding object from a scan report",
                        "required": ["title", "severity", "scan_type", "tool"],
                        "properties": {
                            "title": {"type": "string", "minLength": 1},
                            "severity": {
                                "type": "string",
                                "enum": ["critical", "high", "medium", "low", "info", "unknown"],
                            },
                            "scan_type": {
                                "type": "string",
                                "enum": [
                                    "sast",
                                    "dast",
                                    "sca",
                                    "secrets",
                                    "iac",
                                    "container",
                                    "ml",
                                    "malware",
                                    "pci",
                                ],
                            },
                            "tool": {"type": "string", "minLength": 1},
                        },
                    },
                    "code_snippet": {
                        "type": "string",
                        "description": "Optional caller-supplied code text; no file is opened",
                    },
                },
                "required": ["finding"],
            },
        ),
        types.Tool(
            name="get_scan_report",
            description=(
                "Retrieve a formatted security report from a previous scan result JSON. "
                "Converts raw JSON scan data into a readable Markdown report."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "scan_result_json": {
                        "type": "string",
                        "description": "JSON string from a previous scan result",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json", "sarif"],
                        "description": "Output format",
                        "default": "markdown",
                    },
                },
                "required": ["scan_result_json"],
            },
        ),
        types.Tool(
            name="get_fix_plan",
            description=(
                "Build a read-only remediation plan from scan JSON. Group related findings "
                "by scan type, scanner and rule, and prioritise groups by severity. "
                "Does not run scanners, modify files or call external services."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "scan_result_json": {
                        "type": "string",
                        "description": "JSON string of a previous AggregatedReport",
                    },
                },
                "required": ["scan_result_json"],
            },
        ),
        types.Tool(
            name="compare_scans",
            description=(
                "Compare two scan JSON reports (baseline vs current) and return new, fixed, "
                "and unchanged findings. Use for CI baseline diff or PR-only new findings."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "baseline_json": {
                        "type": "string",
                        "description": "JSON string of baseline AggregatedReport",
                    },
                    "current_json": {
                        "type": "string",
                        "description": "JSON string of current AggregatedReport",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["json", "markdown"],
                        "description": "Output format (default: json)",
                        "default": "json",
                    },
                },
                "required": ["baseline_json", "current_json"],
            },
        ),
        types.Tool(
            name="apply_fix",
            description=(
                "Apply or preview a fix for a specific scan finding. "
                "Only call this when the user explicitly asks to fix a finding — "
                "scans never modify files automatically. "
                "Set apply=false (default) to return fix guidance only; "
                "set apply=true only after the user confirms they want an automated fix."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Project root or scan target path",
                    },
                    "file": {
                        "type": "string",
                        "description": "File path from the finding",
                    },
                    "tool": {
                        "type": "string",
                        "description": "Scanner tool name from the finding (e.g. semgrep, eslint-security)",
                    },
                    "scan_type": {
                        "type": "string",
                        "description": "Scan type from the finding (sast, sca, secrets, iac, etc.)",
                        "default": "sast",
                    },
                    "rule_id": {
                        "type": "string",
                        "description": "Rule ID from the finding",
                        "default": "",
                    },
                    "line": {
                        "type": "integer",
                        "description": "Line number from the finding",
                        "default": 0,
                    },
                    "fix_guidance": {
                        "type": "string",
                        "description": "Fix guidance text from the finding",
                        "default": "",
                    },
                    "apply": {
                        "type": "boolean",
                        "description": "If true, run an automated fix (user must have confirmed)",
                        "default": False,
                    },
                    "semgrep_config": {
                        "type": "string",
                        "description": "Semgrep config when fixing semgrep findings",
                        "default": "auto",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Timeout in seconds for fix commands",
                        "default": 120,
                    },
                },
                "required": ["target", "file", "tool"],
            },
        ),
        types.Tool(
            name="sanitize_report",
            description=(
                "Return a copy of an Argus JSON report that is safe to paste into an AI chat, a "
                "ticket or an email: personal data (emails, phones, SSN/NI, card numbers) and "
                "secret values echoed by scanners are masked, file paths can be replaced with "
                "stable tags, only the most severe findings can be kept, and fields such as raw "
                "tool output are dropped. Line numbers, rule ids and severities are kept."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "scan_result_json": {
                        "type": "string",
                        "description": "An Argus JSON report (from a scan with format json)",
                    },
                    "redact_pii": {"type": "boolean", "default": True},
                    "hash_paths": {
                        "type": "boolean",
                        "default": False,
                        "description": "Replace file paths with [path:1a2b3c4d].ext tags",
                    },
                    "max_findings": {
                        "type": "integer",
                        "description": "Keep only the N most severe findings",
                    },
                    "drop_fields": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Finding fields to remove, e.g. fix_guidance or "
                        "description (file, line, rule_id, severity and tool are always kept)",
                    },
                },
                "required": ["scan_result_json"],
            },
        ),
        types.Tool(
            name="apply_fixes",
            description=(
                "Preview, then apply, automated fixes for many findings at once. "
                "Call with apply=false first: nothing changes, and you get one unified diff for "
                "every fixable finding plus a confirm_token. Show the diff to the user. Only after "
                "the user confirms, call again with apply=true and that confirm_token; if the files "
                "changed since the preview, nothing is written. Findings without an automated fix "
                "(secrets, dependencies, most code findings) are left out."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Project root or scan target path"},
                    "scan_result_json": {
                        "type": "string",
                        "description": "An Argus JSON report; every fixable finding in it is included",
                    },
                    "findings": {
                        "type": "array",
                        "description": "Or: specific findings (file, tool, scan_type, rule_id, line)",
                        "items": {"type": "object"},
                    },
                    "apply": {
                        "type": "boolean",
                        "description": "false = preview only; true = write the previewed diff",
                        "default": False,
                    },
                    "confirm_token": {
                        "type": "string",
                        "description": "The confirm_token from the preview (required with apply=true)",
                        "default": "",
                    },
                    "semgrep_config": {"type": "string", "default": "auto"},
                    "timeout": {"type": "integer", "default": 120},
                },
                "required": ["target"],
            },
        ),
    ]


# ---------------------------------------------------------------------------
# Tool call handler
# ---------------------------------------------------------------------------


async def call_tool(name: str, arguments: dict[str, Any]) -> list[types.TextContent]:
    """Dispatch tool calls to the appropriate scanner."""
    content, _ = await _dispatch_tool(name, arguments)
    return content


async def _dispatch_tool(
    name: str, arguments: dict[str, Any]
) -> tuple[list[types.TextContent], bool]:
    """Dispatch a tool call and say whether it failed.

    ``call_tool`` keeps its signature for direct callers; the server needs the
    flag so a failure reaches the client as ``is_error`` rather than as a
    report that looks like a normal result.
    """
    try:
        if name == "scan_sast":
            return await _handle_scan_sast(arguments), False
        elif name == "scan_dast":
            return await _handle_scan_dast(arguments), False
        elif name == "scan_sca":
            return await _handle_scan_sca(arguments), False
        elif name == "scan_secrets":
            return await _handle_scan_secrets(arguments), False
        elif name == "scan_iac":
            return await _handle_scan_iac(arguments), False
        elif name == "scan_terraform":
            return await _handle_scan_terraform(arguments), False
        elif name == "scan_ansible":
            return await _handle_scan_ansible(arguments), False
        elif name == "scan_ml":
            return await _handle_scan_ml(arguments), False
        elif name == "scan_malware":
            return await _handle_scan_malware(arguments), False
        elif name == "scan_threats":
            return await _handle_scan_threats(arguments), False
        elif name == "triage_malware":
            return await _handle_triage_malware(arguments), False
        elif name == "scan_pci":
            return await _handle_scan_pci(arguments), False
        elif name == "check_unit_tests":
            return await _handle_check_unit_tests(arguments), False
        elif name == "scan_vibe":
            return await _handle_scan_vibe(arguments), False
        elif name == "scan_pii":
            return await _handle_scan_pii(arguments), False
        elif name == "scan_privacy":
            return await _handle_scan_privacy(arguments), False
        elif name == "review_code":
            return await _handle_review_code(arguments), False
        elif name == "scan_container":
            return await _handle_scan_container(arguments), False
        elif name == "scan_all":
            return await _handle_scan_all(arguments), False
        elif name == "check_tools":
            return await _handle_check_tools(), False
        elif name == "explain_finding":
            return await _handle_explain_finding(arguments), False
        elif name == "get_scan_report":
            return await _handle_get_scan_report(arguments), False
        elif name == "compare_scans":
            return await _handle_compare_scans(arguments), False
        elif name == "get_fix_plan":
            return await _handle_get_fix_plan(arguments), False
        elif name == "apply_fix":
            return await _handle_apply_fix(arguments), False
        elif name == "apply_fixes":
            return await _handle_apply_fixes(arguments), False
        elif name == "sanitize_report":
            return await _handle_sanitize_report(arguments), False
        else:
            return [types.TextContent(type="text", text=f"Unknown tool: {name}")], True
    except Exception as exc:
        logger.exception("Error in tool %s", name)
        return [types.TextContent(type="text", text=f"Error running {name}: {exc}")], True


# ---------------------------------------------------------------------------
# Server wiring (mcp SDK v2 registers handlers on the constructor)
# ---------------------------------------------------------------------------


async def _on_list_tools(
    ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
) -> types.ListToolsResult:
    return types.ListToolsResult(tools=await list_tools())


# The v2 low-level Server hands `tools/call` straight to `on_call_tool`; it does not
# check the arguments against the tool's inputSchema the way v1's `@server.call_tool()`
# did. Without this, a call missing `target` reaches the scanner and fails with a
# message that is not even marked as an error.
_TOOL_VALIDATORS: dict[str, jsonschema.Draft202012Validator] | None = None


async def _tool_validators() -> dict[str, jsonschema.Draft202012Validator]:
    """One validator per advertised tool, built once and reused."""
    global _TOOL_VALIDATORS
    if _TOOL_VALIDATORS is None:
        _TOOL_VALIDATORS = {
            tool.name: jsonschema.Draft202012Validator(tool.input_schema)
            for tool in await list_tools()
        }
    return _TOOL_VALIDATORS


def _argument_error(
    name: str, arguments: dict[str, Any], validator: jsonschema.Draft202012Validator
) -> str | None:
    """A message naming the bad fields, or None when the arguments match the schema."""
    errors = sorted(validator.iter_errors(arguments), key=lambda e: list(e.absolute_path))
    if not errors:
        return None
    parts = []
    for error in errors[:3]:
        where = ".".join(str(step) for step in error.absolute_path)
        parts.append(f"{where}: {error.message}" if where else error.message)
    return f"Invalid arguments for {name}: " + "; ".join(parts)


async def _on_call_tool(
    ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
) -> types.CallToolResult:
    arguments = params.arguments or {}
    validator = (await _tool_validators()).get(params.name)
    if validator is not None:
        message = _argument_error(params.name, arguments, validator)
        if message is not None:
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=message)], is_error=True
            )
    content, is_error = await _dispatch_tool(params.name, arguments)
    return types.CallToolResult(content=[*content], is_error=is_error)


async def _on_list_resources(
    ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
) -> types.ListResourcesResult:
    return types.ListResourcesResult(resources=await list_resources())


async def _on_read_resource(
    ctx: ServerRequestContext[Any], params: types.ReadResourceRequestParams
) -> types.ReadResourceResult:
    try:
        contents: list[types.TextResourceContents | types.BlobResourceContents] = [
            *await read_resource(params.uri)
        ]
    except ValueError as exc:
        # A client error, not a crash: mcp 2.4+ reports any other exception as
        # "Internal server error" and drops the message.
        raise MCPError(types.INVALID_PARAMS, str(exc)) from exc
    return types.ReadResourceResult(contents=contents)


server = Server(
    "argus-scan",
    on_list_tools=_on_list_tools,
    on_call_tool=_on_call_tool,
    on_list_resources=_on_list_resources,
    on_read_resource=_on_read_resource,
)


# ---------------------------------------------------------------------------
# Individual handlers
# ---------------------------------------------------------------------------


async def _finish_scan(
    report: AggregatedReport,
    *,
    scan_type: str,
    timer: ScanTimer,
    fmt: str = "markdown",
    fail_on: str | None = None,
    include_raw_json: bool = False,
    target_path: str | None = None,
    vibe: bool = False,
    group_by_rule: bool = False,
) -> list[types.TextContent]:
    """Format scan output and optionally upload to the cloud dashboard."""
    from argus.formatters.sarif import aggregated_report_to_sarif
    from argus.policy import DataPolicy, apply_policy, load_policy
    from argus.redaction import redact_report
    from argus.tools.kev import mark_known_exploited

    await asyncio.to_thread(mark_known_exploited, report.results)
    report_dict = report.to_dict()
    data_policy = DataPolicy()
    if target_path:
        policy = load_policy(start=target_path)
        report_dict = apply_policy(report_dict, policy)
        data_policy = policy.data_policy
    # MCP responses go to an AI client, so personal data is masked unless data_policy says not.
    redact = data_policy.should_redact(leaves_machine=True)
    if redact or data_policy.max_snippet_lines or data_policy.exclude_fields:
        report_dict, _ = redact_report(
            report_dict,
            pii=redact,
            max_snippet_lines=data_policy.max_snippet_lines,
            exclude_fields=data_policy.exclude_fields,
        )

    upload_note = ""

    try:
        upload_status = await upload_scan_report(
            report_dict,
            duration_sec=timer.elapsed,
            fail_on=fail_on,
            scan_type=scan_type,
            target=report.target,
        )
        if upload_status:
            upload_note = f"\n\n☁️ **Cloud dashboard:** {upload_status}"
            logger.info("Cloud upload: %s", upload_status)
    except Exception as exc:
        logger.warning("Cloud upload failed: %s", exc)
        upload_note = f"\n\n⚠️ Cloud upload failed: {exc}"

    if vibe and target_path:
        from argus.vibe_report import format_vibe_markdown, vibe_summary

        summary = vibe_summary(report_dict, target_path, redact_pii=redact)
        if fmt != "json":
            return [
                types.TextContent(
                    type="text",
                    text=with_skipped_note(
                        format_vibe_markdown(summary, report.target), report_dict
                    )
                    + upload_note,
                )
            ]
        report_dict["vibe"] = summary

    if group_by_rule and fmt != "sarif":
        from argus.rule_groups import format_rule_groups_markdown, group_findings_by_rule

        groups = group_findings_by_rule(report_dict)
        if fmt != "json":
            text = (
                with_skipped_note(format_rule_groups_markdown(groups, report.target), report_dict)
                + upload_note
            )
            return [types.TextContent(type="text", text=text)]
        report_dict["rule_groups"] = groups

    if fmt == "json":
        text = json.dumps(report_dict, indent=2)
        if upload_note:
            text += upload_note
        return [types.TextContent(type="text", text=text)]

    if fmt == "sarif":
        text = json.dumps(aggregated_report_to_sarif(report_dict), indent=2)
        if upload_note:
            text += upload_note
        return [types.TextContent(type="text", text=text)]

    md = format_markdown_report(report_dict) + upload_note
    parts: list[types.TextContent] = [types.TextContent(type="text", text=md)]
    if include_raw_json:
        parts.append(
            types.TextContent(
                type="text",
                text=(
                    f"\n\n<details><summary>Raw JSON</summary>\n\n```json\n"
                    f"{json.dumps(report_dict, indent=2)}\n```\n\n</details>"
                ),
            )
        )
    return parts


async def _handle_scan_sast(args: dict[str, Any]) -> list[types.TextContent]:
    timer = ScanTimer()
    target = args["target"]
    tools = args.get("tools")
    semgrep_config = args.get("semgrep_config", "auto")
    timeout = int(args.get("timeout", 300))
    fmt = args.get("format", "markdown")

    if tools:
        tasks = []
        if "semgrep" in tools:
            tasks.append(run_semgrep(target, config=semgrep_config, timeout=timeout))
        if "bandit" in tools:
            tasks.append(run_bandit(target, timeout=timeout))
        if "eslint" in tools:
            tasks.append(run_eslint_security(target, timeout=timeout))
        results = collect_scan_results(await asyncio.gather(*tasks, return_exceptions=True))
    else:
        results = await run_all_sast(target, semgrep_config=semgrep_config, timeout=timeout)

    report = AggregatedReport(target=target, results=list(results))
    return await _finish_scan(
        report,
        scan_type="sast",
        timer=timer,
        fmt=fmt,
        fail_on=args.get("fail_on"),
        group_by_rule=bool(args.get("summary", False)),
        include_raw_json=True,
        target_path=target,
    )


async def _handle_scan_dast(args: dict[str, Any]) -> list[types.TextContent]:
    timer = ScanTimer()
    target_url = args["target_url"]
    tools = args.get("tools")
    timeout = int(args.get("timeout", 600))

    if tools:
        tasks = []
        if "zap" in tools:
            tasks.append(run_zap_baseline(target_url, timeout=timeout))
        if "nikto" in tools:
            tasks.append(run_nikto(target_url, timeout=min(timeout, 300)))
        results = collect_scan_results(await asyncio.gather(*tasks, return_exceptions=True))
    else:
        results = await run_all_dast(target_url, timeout=timeout)

    report = AggregatedReport(target=target_url, results=list(results))
    return await _finish_scan(
        report,
        scan_type="dast",
        timer=timer,
        fmt=args.get("format", "markdown"),
        fail_on=args.get("fail_on"),
        group_by_rule=bool(args.get("summary", False)),
    )


async def _handle_scan_sca(args: dict[str, Any]) -> list[types.TextContent]:
    timer = ScanTimer()
    target = args["target"]
    tools = args.get("tools")
    timeout = int(args.get("timeout", 300))

    if tools:
        tasks = []
        if "trivy" in tools:
            tasks.append(run_trivy_fs(target, timeout=timeout))
        if "safety" in tools:
            tasks.append(run_safety(target, timeout=timeout))
        if "pip-audit" in tools:
            tasks.append(run_pip_audit(target, timeout=timeout))
        if "npm-audit" in tools:
            tasks.append(run_npm_audit(target, timeout=timeout))
        if "govulncheck" in tools:
            tasks.append(run_govulncheck(target, timeout=timeout))
        if "composer-audit" in tools:
            tasks.append(run_composer_audit(target, timeout=timeout))
        results = collect_scan_results(await asyncio.gather(*tasks, return_exceptions=True))
    else:
        results = await run_all_sca(target, timeout=timeout)

    report = AggregatedReport(target=target, results=list(results))
    return await _finish_scan(
        report,
        scan_type="sca",
        timer=timer,
        fmt=args.get("format", "markdown"),
        fail_on=args.get("fail_on"),
        group_by_rule=bool(args.get("summary", False)),
    )


async def _handle_scan_secrets(args: dict[str, Any]) -> list[types.TextContent]:
    timer = ScanTimer()
    target = args["target"]
    tools = args.get("tools")
    timeout = int(args.get("timeout", 180))

    if tools:
        tasks = []
        if "gitleaks" in tools:
            tasks.append(run_gitleaks(target, timeout=timeout))
        if "detect-secrets" in tools:
            tasks.append(run_detect_secrets(target, timeout=timeout))
        if "trufflehog" in tools:
            tasks.append(run_trufflehog(target, timeout=timeout))
        results = collect_scan_results(await asyncio.gather(*tasks, return_exceptions=True))
    else:
        results = await run_all_secrets(target, timeout=timeout)

    report = AggregatedReport(target=target, results=list(results))
    return await _finish_scan(
        report,
        scan_type="secrets",
        timer=timer,
        fmt=args.get("format", "markdown"),
        fail_on=args.get("fail_on"),
        group_by_rule=bool(args.get("summary", False)),
    )


async def _handle_scan_iac(args: dict[str, Any]) -> list[types.TextContent]:
    timer = ScanTimer()
    target = args["target"]
    framework = args.get("framework")
    tools = args.get("tools")
    timeout = int(args.get("timeout", 300))

    if tools:
        tasks = []
        if "checkov" in tools:
            tasks.append(run_checkov(target, framework=framework, timeout=timeout))
        if "trivy-config" in tools:
            tasks.append(run_trivy_config(target, timeout=timeout))
        if "terrascan" in tools:
            tasks.append(run_terrascan(target, timeout=timeout))
        results = collect_scan_results(await asyncio.gather(*tasks, return_exceptions=True))
    else:
        results = await run_all_iac(target, timeout=timeout)

    report = AggregatedReport(target=target, results=list(results))
    return await _finish_scan(
        report,
        scan_type="iac",
        timer=timer,
        fmt=args.get("format", "markdown"),
        fail_on=args.get("fail_on"),
        group_by_rule=bool(args.get("summary", False)),
    )


async def _handle_scan_terraform(args: dict[str, Any]) -> list[types.TextContent]:
    timer = ScanTimer()
    target = args["target"]
    tools = args.get("tools")
    timeout = int(args.get("timeout", 300))

    if tools:
        tasks = []
        if "tfsec" in tools:
            tasks.append(run_tfsec(target, timeout=timeout))
        if "tflint" in tools:
            tasks.append(run_tflint(target, timeout=min(timeout, 120)))
        if "terraform-validate" in tools:
            tasks.append(run_terraform_validate(target, timeout=min(timeout, 60)))
        if "kics" in tools:
            tasks.append(run_kics_terraform(target, timeout=timeout))
        if "checkov" in tools:
            tasks.append(run_checkov_terraform(target, timeout=timeout))
        results = collect_scan_results(await asyncio.gather(*tasks, return_exceptions=True))
    else:
        results = await run_all_terraform(target, timeout=timeout)

    report = AggregatedReport(target=target, results=list(results))
    return await _finish_scan(
        report,
        scan_type="terraform",
        timer=timer,
        fmt=args.get("format", "markdown"),
        fail_on=args.get("fail_on"),
        group_by_rule=bool(args.get("summary", False)),
    )


async def _handle_scan_ansible(args: dict[str, Any]) -> list[types.TextContent]:
    timer = ScanTimer()
    target = args["target"]
    tools = args.get("tools")
    timeout = int(args.get("timeout", 300))
    profile = args.get("ansible_lint_profile", "safety")

    results = await run_all_ansible(
        target, timeout=timeout, tools=tools or None, ansible_lint_profile=profile
    )

    report = AggregatedReport(target=target, results=list(results))
    return await _finish_scan(
        report,
        scan_type="ansible",
        timer=timer,
        fmt=args.get("format", "markdown"),
        fail_on=args.get("fail_on"),
        group_by_rule=bool(args.get("summary", False)),
    )


async def _handle_scan_ml(args: dict[str, Any]) -> list[types.TextContent]:
    timer = ScanTimer()
    target = args["target"]
    fmt = args.get("format", "markdown")

    result = await run_ml_scan(target)
    report = AggregatedReport(target=target, results=[result])
    return await _finish_scan(
        report,
        scan_type="ml",
        timer=timer,
        fmt=fmt,
        fail_on=args.get("fail_on"),
        group_by_rule=bool(args.get("summary", False)),
        include_raw_json=True,
        target_path=target,
    )


async def _handle_scan_malware(args: dict[str, Any]) -> list[types.TextContent]:
    timer = ScanTimer()
    target = args["target"]
    fmt = args.get("format", "markdown")

    result = await run_malware_scan(target)
    report = AggregatedReport(target=target, results=[result])
    return await _finish_scan(
        report,
        scan_type="malware",
        timer=timer,
        fmt=fmt,
        fail_on=args.get("fail_on"),
        group_by_rule=bool(args.get("summary", False)),
        include_raw_json=True,
        target_path=target,
    )


async def _handle_scan_threats(args: dict[str, Any]) -> list[types.TextContent]:
    from argus.tools.threat_intel import run_threat_scan

    timer = ScanTimer()
    target = args["target"]
    result = await run_threat_scan(target)
    report = AggregatedReport(target=target, results=[result])
    return await _finish_scan(
        report,
        scan_type="threats",
        timer=timer,
        fmt=args.get("format", "markdown"),
        fail_on=args.get("fail_on"),
        group_by_rule=bool(args.get("summary", False)),
        include_raw_json=True,
        target_path=target,
    )


async def _handle_triage_malware(args: dict[str, Any]) -> list[types.TextContent]:
    result = await run_malware_triage(args["target"], args.get("max_files", 10))
    return [types.TextContent(type="text", text=json.dumps(result, indent=2))]


async def _handle_scan_pci(args: dict[str, Any]) -> list[types.TextContent]:
    timer = ScanTimer()
    target = args["target"]
    fmt = args.get("format", "markdown")

    result = await run_pci_scan(target)
    report = AggregatedReport(target=target, results=[result])
    return await _finish_scan(
        report,
        scan_type="pci",
        timer=timer,
        fmt=fmt,
        fail_on=args.get("fail_on"),
        group_by_rule=bool(args.get("summary", False)),
        include_raw_json=True,
        target_path=target,
    )


async def _handle_scan_pii(args: dict[str, Any]) -> list[types.TextContent]:
    timer = ScanTimer()
    target = args["target"]
    result = await run_pii_scan(target)
    report = AggregatedReport(target=target, results=[result])
    return await _finish_scan(
        report,
        scan_type="pii",
        timer=timer,
        fmt=args.get("format", "markdown"),
        fail_on=args.get("fail_on"),
        group_by_rule=bool(args.get("summary", False)),
        include_raw_json=True,
        target_path=target,
    )


async def _handle_check_unit_tests(args: dict[str, Any]) -> list[types.TextContent]:
    from argus.unit_test_report import format_tests_markdown, run_unit_test_scan, tests_summary

    target = args["target"]
    report = AggregatedReport(target=target, results=await run_unit_test_scan(target)).to_dict()
    summary = tests_summary(report, target, redact_pii=True)
    if args.get("format") == "json":
        return [types.TextContent(type="text", text=json.dumps(summary, indent=2))]
    return [types.TextContent(type="text", text=format_tests_markdown(summary, target))]


async def _handle_scan_vibe(args: dict[str, Any]) -> list[types.TextContent]:
    from argus.vibe_report import run_vibe_scan

    timer = ScanTimer()
    target = args["target"]
    report = AggregatedReport(target=target, results=await run_vibe_scan(target))
    return await _finish_scan(
        report,
        scan_type="vibe",
        timer=timer,
        fmt=args.get("format", "markdown"),
        fail_on=args.get("fail_on"),
        target_path=target,
        vibe=True,
    )


async def _handle_scan_privacy(args: dict[str, Any]) -> list[types.TextContent]:
    timer = ScanTimer()
    target = args["target"]
    result = await run_privacy_scan(target)
    report = AggregatedReport(target=target, results=[result])
    return await _finish_scan(
        report,
        scan_type="privacy",
        timer=timer,
        fmt=args.get("format", "markdown"),
        fail_on=args.get("fail_on"),
        group_by_rule=bool(args.get("summary", False)),
        include_raw_json=True,
        target_path=target,
    )


async def _handle_review_code(args: dict[str, Any]) -> list[types.TextContent]:
    timer = ScanTimer()
    target = args["target"]
    fmt = args.get("format", "markdown")
    staged = bool(args.get("staged", False))
    base = args.get("base") or None
    timeout = int(args.get("timeout", 300))
    semgrep_config = args.get("semgrep_config", "auto")

    report = await run_review(
        target,
        staged=staged,
        base=base,
        timeout=timeout,
        semgrep_config=semgrep_config,
    )
    # Prepend a short review preamble for markdown clients.
    contents = await _finish_scan(
        report,
        scan_type="review",
        timer=timer,
        fmt=fmt,
        fail_on=args.get("fail_on"),
        include_raw_json=True,
        target_path=target,
    )
    if fmt == "markdown":
        preamble = "\n".join(f"> {line}" for line in review_summary_lines(report))
        if contents and contents[0].text:
            contents[0] = types.TextContent(
                type="text",
                text=f"{preamble}\n\n{contents[0].text}",
            )
    return contents


async def _handle_scan_container(args: dict[str, Any]) -> list[types.TextContent]:
    timer = ScanTimer()
    image = args["image"]
    timeout = int(args.get("timeout", 300))

    result = await run_trivy_image(image, timeout=timeout)
    report = AggregatedReport(target=image, results=[result])
    return await _finish_scan(
        report,
        scan_type="container",
        timer=timer,
        fmt=args.get("format", "markdown"),
        fail_on=args.get("fail_on"),
        group_by_rule=bool(args.get("summary", False)),
    )


async def _handle_scan_all(args: dict[str, Any]) -> list[types.TextContent]:
    timer = ScanTimer()
    target = args["target"]
    target_url = args.get("target_url")
    container_image = args.get("container_image")
    timeout = int(args.get("timeout", 300))
    fmt = args.get("format", "markdown")

    all_results = []

    # Run code-level scans in parallel
    code_tasks = [
        run_all_sast(target, timeout=timeout),
        run_all_sca(target, timeout=timeout),
        run_all_secrets(target, timeout=timeout),
        run_all_iac(target, timeout=timeout),
        run_ml_scan(target),
        run_malware_scan(target),
        run_pci_scan(target),
    ]
    code_scan_results = await asyncio.gather(*code_tasks, return_exceptions=True)
    for batch in code_scan_results:
        if isinstance(batch, list):
            all_results.extend(batch)
        elif not isinstance(batch, BaseException):
            all_results.append(batch)

    # Optional DAST
    if target_url:
        dast_results = await run_all_dast(target_url, timeout=min(timeout, 600))
        all_results.extend(dast_results)

    # Optional container scan
    if container_image:
        container_result = await run_trivy_image(container_image, timeout=timeout)
        all_results.append(container_result)

    report = AggregatedReport(target=target, results=all_results)
    return await _finish_scan(
        report,
        scan_type="all",
        timer=timer,
        fmt=fmt,
        fail_on=args.get("fail_on"),
        target_path=target,
        group_by_rule=bool(args.get("summary", False)),
    )


TOOLS_REGISTRY: dict[str, dict[str, str]] = {
    "semgrep": {
        "category": "SAST",
        "install": "pip install semgrep",
        "docs": "https://semgrep.dev/docs/getting-started/",
    },
    "bandit": {
        "category": "SAST (Python)",
        "install": "pip install bandit",
        "docs": "https://bandit.readthedocs.io/",
    },
    "flake8": {
        "category": "SAST (Python)",
        "install": "pip install flake8 flake8-bandit",
        "docs": "https://flake8.pycqa.org/",
    },
    "eslint": {
        "category": "SAST (JS/TS)",
        "install": "npm install -g eslint eslint-plugin-security",
        "docs": "https://github.com/eslint-community/eslint-plugin-security",
    },
    "trivy": {
        "category": "SCA / IaC / Container",
        "install": "brew install trivy  OR  curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh",
        "docs": "https://aquasecurity.github.io/trivy/",
    },
    "safety": {
        "category": "SCA (Python)",
        "install": "pip install safety",
        "docs": "https://pyup.io/safety/",
    },
    "pip-audit": {
        "category": "SCA (Python)",
        "install": "pip install pip-audit",
        "docs": "https://pypi.org/project/pip-audit/",
    },
    "npm": {
        "category": "SCA (Node.js)",
        "install": "Install Node.js from https://nodejs.org/",
        "docs": "https://docs.npmjs.com/cli/v10/commands/npm-audit",
    },
    "govulncheck": {
        "category": "SCA (Go)",
        "install": "go install golang.org/x/vuln/cmd/govulncheck@v1.10.0",
        "docs": "https://go.dev/doc/tutorial/govulncheck",
    },
    "composer": {
        "category": "SCA (PHP)",
        "install": "Download Composer 2.11.3 from https://getcomposer.org/download/",
        "docs": "https://getcomposer.org/doc/03-cli.md#audit",
    },
    "gitleaks": {
        "category": "Secret Scanning",
        "install": "brew install gitleaks  OR  go install github.com/gitleaks/gitleaks/v8@latest",
        "docs": "https://github.com/gitleaks/gitleaks",
    },
    "detect-secrets": {
        "category": "Secret Scanning",
        "install": "pip install detect-secrets",
        "docs": "https://github.com/Yelp/detect-secrets",
    },
    "trufflehog": {
        "category": "Secret Scanning",
        "install": "brew install trufflehog  OR  curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin",
        "docs": "https://github.com/trufflesecurity/trufflehog",
    },
    "checkov": {
        "category": "IaC / Terraform / Ansible",
        "install": "pip install checkov",
        "docs": "https://www.checkov.io/",
    },
    "terrascan": {
        "category": "IaC",
        "install": "brew install terrascan  OR  curl -L https://github.com/tenable/terrascan/releases/latest/download/terrascan_Linux_x86_64.tar.gz | tar -xz",
        "docs": "https://runterrascan.io/",
    },
    "tfsec": {
        "category": "Terraform SAST",
        "install": "brew install tfsec  OR  go install github.com/aquasecurity/tfsec/cmd/tfsec@latest",
        "docs": "https://aquasecurity.github.io/tfsec/",
    },
    "tflint": {
        "category": "Terraform Linter",
        "install": "brew install tflint  OR  curl -s https://raw.githubusercontent.com/terraform-linters/tflint/master/install_linux.sh | bash",
        "docs": "https://github.com/terraform-linters/tflint",
    },
    "terraform": {
        "category": "Terraform (validate)",
        "install": "brew install terraform  OR  https://developer.hashicorp.com/terraform/downloads",
        "docs": "https://developer.hashicorp.com/terraform/cli/commands/validate",
    },
    "kics": {
        "category": "IaC / Terraform / Ansible (KICS)",
        "install": "brew install kics  OR  go install github.com/Checkmarx/kics/v2@latest",
        "docs": "https://kics.io/",
    },
    "ansible-lint": {
        "category": "Ansible",
        "install": "pip install ansible-lint  OR  pipx install ansible-lint",
        "docs": "https://ansible.readthedocs.io/projects/lint/",
    },
    "docker": {
        "category": "DAST / Container (required for ZAP)",
        "install": "https://docs.docker.com/get-docker/",
        "docs": "https://www.zaproxy.org/docs/docker/baseline-scan/",
    },
    "nikto": {
        "category": "DAST",
        "install": "brew install nikto  OR  apt install nikto",
        "docs": "https://cirt.net/Nikto2",
    },
}


async def _handle_check_tools() -> list[types.TextContent]:
    lines = ["# Security Tool Availability\n"]
    lines.append("| Tool | Category | Status | Install Command |")
    lines.append("|------|----------|--------|-----------------|")

    available_count = 0
    for tool, info in TOOLS_REGISTRY.items():
        available = is_tool_available(tool)
        status = "✅ Installed" if available else "❌ Not installed"
        if available:
            available_count += 1
        install = info["install"] if not available else "—"
        lines.append(f"| `{tool}` | {info['category']} | {status} | `{install}` |")

    lines.append(f"\n**{available_count}/{len(TOOLS_REGISTRY)} tools installed.**\n")

    if available_count < len(TOOLS_REGISTRY):
        lines.append("\n## Quick Install (missing tools)\n")
        lines.append("```bash")
        for tool, info in TOOLS_REGISTRY.items():
            if not is_tool_available(tool):
                lines.append(f"# {tool} ({info['category']})")
                lines.append(info["install"])
        lines.append("```")

    return [types.TextContent(type="text", text="\n".join(lines))]


async def _handle_explain_finding(args: dict[str, Any]) -> list[types.TextContent]:
    from argus.remediation.explain import explain_finding

    try:
        explanation = explain_finding(args.get("finding"), args.get("code_snippet"))
    except ValueError as exc:
        return [types.TextContent(type="text", text=f"Invalid finding: {exc}")]
    return [types.TextContent(type="text", text=json.dumps(explanation, indent=2))]


async def _handle_get_scan_report(args: dict[str, Any]) -> list[types.TextContent]:
    from argus.formatters.sarif import aggregated_report_to_sarif

    try:
        data = json.loads(args["scan_result_json"])
    except json.JSONDecodeError as e:
        return [types.TextContent(type="text", text=f"Invalid JSON: {e}")]

    fmt = args.get("format", "markdown")
    if fmt == "json":
        return [types.TextContent(type="text", text=json.dumps(data, indent=2))]
    if fmt == "sarif":
        return [
            types.TextContent(
                type="text",
                text=json.dumps(aggregated_report_to_sarif(data), indent=2),
            )
        ]

    md = format_markdown_report(data)
    return [types.TextContent(type="text", text=md)]


async def _handle_get_fix_plan(args: dict[str, Any]) -> list[types.TextContent]:
    from argus.remediation.plan import build_fix_plan

    raw = args.get("scan_result_json")
    if not isinstance(raw, str):
        return [
            types.TextContent(type="text", text="Invalid input: scan_result_json must be a string")
        ]
    try:
        plan = build_fix_plan(json.loads(raw))
    except (ValueError, TypeError) as exc:
        return [types.TextContent(type="text", text=f"Invalid scan report: {exc}")]
    return [types.TextContent(type="text", text=json.dumps(plan, indent=2))]


async def _handle_compare_scans(args: dict[str, Any]) -> list[types.TextContent]:
    from argus.compare import compare_reports

    try:
        baseline = json.loads(args["baseline_json"])
        current = json.loads(args["current_json"])
    except json.JSONDecodeError as e:
        return [types.TextContent(type="text", text=f"Invalid JSON: {e}")]

    diff = compare_reports(baseline, current)
    fmt = args.get("format", "json")

    if fmt == "markdown":
        lines = [
            "# Scan Comparison",
            "",
            f"- **New:** {diff['summary']['new']}",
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

    return [types.TextContent(type="text", text=text)]


async def _handle_apply_fix(args: dict[str, Any]) -> list[types.TextContent]:
    result = await apply_finding_fix(
        target=args["target"],
        file=args["file"],
        tool=args["tool"],
        scan_type=args.get("scan_type", "sast"),
        rule_id=args.get("rule_id", ""),
        line=int(args.get("line", 0)),
        fix_guidance=args.get("fix_guidance", ""),
        apply=bool(args.get("apply", False)),
        semgrep_config=args.get("semgrep_config", "auto"),
        timeout=int(args.get("timeout", 120)),
    )
    return [types.TextContent(type="text", text=json.dumps(result, indent=2))]


async def _handle_sanitize_report(args: dict[str, Any]) -> list[types.TextContent]:
    from argus.redaction import sanitize_report

    raw = args.get("scan_result_json")
    try:
        report = json.loads(raw) if isinstance(raw, str) else raw
    except json.JSONDecodeError as exc:
        return [types.TextContent(type="text", text=json.dumps({"error": f"Invalid JSON: {exc}"}))]
    if not isinstance(report, dict) or "results" not in report:
        error = {"error": "scan_result_json must be an Argus JSON report (with 'results')."}
        return [types.TextContent(type="text", text=json.dumps(error))]
    max_findings = args.get("max_findings")
    result = sanitize_report(
        report,
        redact_pii=bool(args.get("redact_pii", True)),
        hash_paths=bool(args.get("hash_paths", False)),
        max_findings=int(max_findings) if max_findings is not None else None,
        drop_fields=[str(f) for f in args.get("drop_fields") or []],
    )
    return [types.TextContent(type="text", text=json.dumps(result, indent=2))]


async def _handle_apply_fixes(args: dict[str, Any]) -> list[types.TextContent]:
    from argus.tools.batch_fix import FixItem, batch_fix, items_from_report

    items: list[FixItem] = []
    if args.get("scan_result_json"):
        raw = args["scan_result_json"]
        items.extend(items_from_report(json.loads(raw) if isinstance(raw, str) else raw))
    for finding in args.get("findings") or []:
        if isinstance(finding, dict):
            items.append(FixItem.from_dict(finding))
    if not items:
        text = json.dumps({"error": "Pass scan_result_json or findings."}, indent=2)
        return [types.TextContent(type="text", text=text)]
    result = await batch_fix(
        args["target"],
        items,
        apply=bool(args.get("apply", False)),
        confirm_token=str(args.get("confirm_token", "")),
        semgrep_config=args.get("semgrep_config", "auto"),
        timeout=int(args.get("timeout", 120)),
    )
    return [types.TextContent(type="text", text=json.dumps(result, indent=2))]


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


async def main() -> None:
    """Run the MCP server over stdio."""
    from argus import __version__
    from argus.branding import server_branding

    logger.info("Starting argus-scan server")
    async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            InitializationOptions(
                server_name="argus-scan",
                server_version=__version__,
                capabilities=server.get_capabilities(
                    notification_options=NotificationOptions(),
                    experimental_capabilities={},
                ),
                **server_branding(),
            ),
        )


def run() -> None:
    """Synchronous entry point for CLI."""
    asyncio.run(main())


if __name__ == "__main__":
    run()
