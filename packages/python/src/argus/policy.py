"""Load and apply .argus.yml scan policy."""

from __future__ import annotations

import copy
import fnmatch
import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

import yaml

from argus.utils import refresh_report_summary

POLICY_FILENAME = ".argus.yml"


@dataclass
class Suppression:
    rule_id: str = ""
    path: str = ""
    reason: str = ""
    expires: str | None = None

    def matches(self, finding: dict[str, Any]) -> bool:
        if self.rule_id and finding.get("rule_id") != self.rule_id:
            if self.rule_id not in (finding.get("title", ""), finding.get("tool", "")):
                return False
        if self.path:
            file_path = finding.get("file", "")
            if not fnmatch.fnmatch(file_path, self.path) and not fnmatch.fnmatch(
                Path(file_path).name, self.path
            ):
                return False
        if self.expires:
            try:
                if date.fromisoformat(self.expires) < date.today():
                    return False
            except ValueError:
                pass
        return True


_ADVISORY_ID = re.compile(
    r"\b(?:GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|CVE-\d{4}-\d{4,}|GO-\d{4}-\d{4,}"
    r"|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d{4}|OSV-\d{4}-\d+|MAL-\d{4}-\d+)\b"
)
EXPIRY_WARNING_DAYS = 14


def finding_ids(finding: dict[str, Any]) -> set[str]:
    """Every advisory / rule id a finding carries (rule id, CVEs, ids in text and links).

    A dependency finding can cover several advisories, so an accepted GHSA may not be its
    main rule id.
    """
    ids = {str(finding.get("rule_id") or "")}
    text = " ".join(
        [
            str(finding.get("cve") or ""),
            str(finding.get("description") or ""),
            " ".join(str(r) for r in finding.get("references") or []),
        ]
    )
    ids.update(_ADVISORY_ID.findall(text))
    ids.update(c.strip() for c in str(finding.get("cve") or "").split(","))
    ids.discard("")
    return ids


@dataclass
class AcceptedRisk:
    """A known finding the team has decided to live with until ``expires``.

    It stays in the report, marked as accepted, and does not fail ``--fail-on`` until it
    expires. Unlike a suppression it is never hidden.
    """

    id: str
    package: str = ""
    path: str = ""
    reason: str = ""
    expires: str = ""

    def expiry(self) -> date | None:
        try:
            return date.fromisoformat(str(self.expires))
        except ValueError:
            return None

    def matches(self, finding: dict[str, Any]) -> bool:
        if self.id not in finding_ids(finding):
            return False
        if self.package and finding.get("package") and finding.get("package") != self.package:
            return False
        if self.path:
            file_path = str(finding.get("file", ""))
            if not fnmatch.fnmatch(file_path, self.path) and not fnmatch.fnmatch(
                Path(file_path).name, self.path
            ):
                return False
        return True


@dataclass
class DataPolicy:
    """``data_policy`` in .argus.yml: what personal data may appear in scan output (#54).

    ``redact_pii``: ``auto`` (default) masks personal data in output that leaves the machine
    (SARIF, MCP responses, cloud upload) and keeps it in the terminal and local JSON; ``true``
    masks it everywhere; ``false`` nowhere except the cloud upload (ARGUS_UPLOAD_REDACT).
    """

    redact_pii: str = "auto"  # auto | true | false
    max_snippet_lines: int | None = None
    exclude_fields: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DataPolicy:
        raw = data.get("redact_pii", "auto")
        redact = "true" if raw is True else "false" if raw is False else str(raw).strip().lower()
        if redact not in {"auto", "true", "false"}:
            redact = "auto"
        lines = data.get("max_snippet_lines")
        return cls(
            redact_pii=redact,
            max_snippet_lines=int(lines) if isinstance(lines, int) and lines > 0 else None,
            exclude_fields=[str(f) for f in data.get("exclude_fields", []) or []],
        )

    def should_redact(self, *, leaves_machine: bool, cli_flag: bool | None = None) -> bool:
        if cli_flag is not None:
            return cli_flag
        if self.redact_pii == "true":
            return True
        if self.redact_pii == "false":
            return False
        return leaves_machine


@dataclass
class PolicyConfig:
    fail_on: str = "never"
    min_severity: str = "low"
    exclude_paths: list[str] = field(default_factory=list)
    tools: list[str] | None = None
    semgrep_config: str = "auto"
    baseline: str | None = None
    fail_on_new_only: bool = False
    fail_on_low_confidence: bool = False
    suppressions: list[Suppression] = field(default_factory=list)
    accepted_risks: list[AcceptedRisk] = field(default_factory=list)
    scans: list[str] | None = None
    data_policy: DataPolicy = field(default_factory=lambda: DataPolicy())

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PolicyConfig:
        suppressions = []
        for item in data.get("suppressions", []) or []:
            if isinstance(item, dict):
                suppressions.append(
                    Suppression(
                        rule_id=str(item.get("rule_id", "")),
                        path=str(item.get("path", "")),
                        reason=str(item.get("reason", "")),
                        expires=item.get("expires"),
                    )
                )
        accepted = [
            AcceptedRisk(
                id=str(item.get("id", "")).strip(),
                package=str(item.get("package", "") or ""),
                path=str(item.get("path", "") or ""),
                reason=str(item.get("reason", "") or ""),
                expires=str(item.get("expires", "") or ""),
            )
            for item in data.get("accepted_risks", []) or []
            if isinstance(item, dict) and item.get("id")
        ]
        semgrep = data.get("semgrep") or {}
        return cls(
            fail_on=str(data.get("fail_on", "never")),
            min_severity=str(data.get("min_severity", "low")),
            exclude_paths=[str(p) for p in data.get("exclude_paths", []) or []],
            tools=[str(t) for t in data["tools"]] if data.get("tools") else None,
            semgrep_config=str(semgrep.get("config", data.get("semgrep_config", "auto"))),
            baseline=data.get("baseline"),
            fail_on_new_only=bool(data.get("fail_on_new_only", False)),
            fail_on_low_confidence=bool(data.get("fail_on_low_confidence", False)),
            suppressions=suppressions,
            accepted_risks=accepted,
            scans=[str(s) for s in data["scans"]] if data.get("scans") else None,
            data_policy=DataPolicy.from_dict(data.get("data_policy") or {}),
        )


def find_policy_file(start: str | Path) -> Path | None:
    """Walk up from start directory looking for .argus.yml."""
    current = Path(start).resolve()
    if current.is_file():
        current = current.parent
    for directory in [current, *current.parents]:
        candidate = directory / POLICY_FILENAME
        if candidate.is_file():
            return candidate
    return None


def load_policy(path: str | Path | None = None, start: str | Path | None = None) -> PolicyConfig:
    """Load policy from explicit path or by discovering .argus.yml."""
    policy_path = Path(path) if path else None
    if policy_path is None and start is not None:
        policy_path = find_policy_file(start)
    if policy_path is None or not policy_path.is_file():
        return PolicyConfig()
    data = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return PolicyConfig()
    return PolicyConfig.from_dict(data)


_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


def _path_excluded(file_path: str, patterns: list[str]) -> bool:
    if not file_path:
        return False
    name = Path(file_path).name
    for pattern in patterns:
        if fnmatch.fnmatch(file_path, pattern) or fnmatch.fnmatch(name, pattern):
            return True
        if pattern.rstrip("/") in file_path.replace("\\", "/"):
            return True
    return False


def _is_suppressed(finding: dict[str, Any], suppressions: list[Suppression]) -> bool:
    return any(s.matches(finding) for s in suppressions)


def apply_policy(
    report_dict: dict[str, Any], policy: PolicyConfig, *, filter_severity: bool = True
) -> dict[str, Any]:
    """Filter findings by policy rules (paths, severity, suppressions).

    ``min_severity`` only hides findings from what is shown. The CLI passes
    ``filter_severity=False`` and hides them at display time, so ``--fail-on`` still sees
    every finding (``--min-severity critical --fail-on high`` must fail on a high finding).
    """
    report = copy.deepcopy(report_dict)
    min_threshold = _SEV_ORDER.get(policy.min_severity, 99) if filter_severity else 99

    for result in report.get("results", []):
        filtered: list[dict[str, Any]] = []
        for finding in result.get("findings", []):
            if _path_excluded(finding.get("file", ""), policy.exclude_paths):
                continue
            if _is_suppressed(finding, policy.suppressions):
                continue
            sev = _SEV_ORDER.get(finding.get("severity", "unknown"), 99)
            if sev > min_threshold:
                continue
            filtered.append(finding)
        result["findings"] = filtered
        _drop_excluded_skips(result.get("metadata") or {}, policy.exclude_paths)

    notes = _apply_accepted_risks(report, policy.accepted_risks)
    if notes:
        report["policy_notes"] = notes
    refresh_report_summary(report)
    return report


def _drop_excluded_skips(metadata: dict[str, Any], patterns: list[str]) -> None:
    """A path the policy excludes was not expected to be scanned, so it is not listed as skipped."""
    if not patterns or "skipped_files" not in metadata:
        return
    kept = [s for s in metadata["skipped_files"] if not _path_excluded(s["path"], patterns)]
    if kept:
        metadata.update(skipped_files=kept, skipped_count=len(kept))
    else:
        for key in ("skipped_files", "skipped_count", "ignored_count"):
            metadata.pop(key, None)


def _apply_accepted_risks(
    report: dict[str, Any], risks: list[AcceptedRisk], today: date | None = None
) -> list[str]:
    """Mark findings covered by an unexpired accepted risk; return notes for the run."""
    today = today or date.today()
    notes: list[str] = []
    active: list[AcceptedRisk] = []
    for risk in risks:
        expiry = risk.expiry()
        if expiry is None:
            notes.append(
                f"Accepted risk {risk.id} is ignored: add expires: YYYY-MM-DD (and a reason) "
                "so it gets reviewed."
            )
        else:
            active.append(risk)
    used: set[int] = set()
    for result in report.get("results", []):
        for finding in result.get("findings", []):
            for index, risk in enumerate(active):
                if not risk.matches(finding):
                    continue
                used.add(index)
                expiry = risk.expiry()
                assert expiry is not None
                if expiry < today:
                    finding["accepted_risk_expired"] = risk.expires
                    continue
                finding["accepted_risk"] = {
                    "id": risk.id,
                    "reason": risk.reason,
                    "expires": risk.expires,
                }
                break
    for index, risk in enumerate(active):
        expiry = risk.expiry()
        assert expiry is not None
        why = f" ({risk.reason})" if risk.reason else ""
        if index not in used:
            notes.append(
                f"Accepted risk {risk.id} matched no finding: it may be fixed; remove it from "
                ".argus.yml."
            )
        elif expiry < today:
            notes.append(
                f"Accepted risk {risk.id} expired on {risk.expires} and counts again{why}. "
                "Fix it or review it and set a new expiry date."
            )
        elif (expiry - today).days <= EXPIRY_WARNING_DAYS:
            days = (expiry - today).days
            notes.append(
                f"Accepted risk {risk.id} expires in {days} day{'s' if days != 1 else ''} "
                f"({risk.expires}){why}."
            )
    return notes


def merge_cli_policy(
    policy: PolicyConfig,
    *,
    fail_on: str | None = None,
    min_severity: str | None = None,
    tools: list[str] | None = None,
    semgrep_config: str | None = None,
) -> PolicyConfig:
    """CLI flags override policy file when explicitly set."""
    merged = copy.copy(policy)
    if fail_on is not None and fail_on != "never":
        merged.fail_on = fail_on
    if min_severity is not None and min_severity != "low":
        merged.min_severity = min_severity
    if tools:
        merged.tools = tools
    if semgrep_config is not None and semgrep_config != "auto":
        merged.semgrep_config = semgrep_config
    return merged
