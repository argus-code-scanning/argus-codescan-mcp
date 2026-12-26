"""Sensitive-data detection and redaction for AI responses, logs and user input.

``detect_leaks`` reports what leaked and where. ``redact_leaks`` replaces each value with
``[REDACTED_<TYPE>]``. Raw values are never put in a finding: only a masked preview.

Strictness picks the types checked by default:

* low: credentials (API keys, tokens, private keys, connection strings with a password),
  card numbers, Social Security numbers.
* medium (default): plus emails, phone numbers, national IDs and system-prompt leaks.
* high: plus any long high-entropy token and connection strings without a password.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from argus.guard.common import Strictness, check_strictness, luhn_valid, shannon_entropy


@dataclass(frozen=True)
class _Detector:
    type: str
    pattern: re.Pattern[str]
    group: int = 0  # the capture group holding the sensitive value
    check: Callable[[str], bool] | None = None
    levels: tuple[str, ...] = ("low", "medium", "high")


def _card_ok(value: str) -> bool:
    digits = re.sub(r"[ -]", "", value)
    return 13 <= len(digits) <= 19 and luhn_valid(digits) and len(set(digits)) > 1


def _ssn_ok(value: str) -> bool:
    area, group, serial = value.split("-")
    return (
        area not in ("000", "666")
        and not area.startswith("9")
        and group != "00"
        and serial != "0000"
    )


def _secret_ok(value: str) -> bool:
    lowered = value.lower()
    if lowered in {"true", "false", "null", "none", "undefined", "password", "changeme"}:
        return False
    if re.fullmatch(
        r"(x+|\*+|\.+|<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|your[_-].*|example.*)", lowered
    ):
        return False
    # A reference to where the secret lives, not the secret: os.environ[...], getenv(...), MY_API_KEY.
    if re.search(r"[\[(]", value) or re.fullmatch(r"[A-Z][A-Z0-9_]+", value):
        return False
    if re.match(r"(os|process|env|config|settings|self|this|secrets|vault)\.", value):
        return False
    return shannon_entropy(value) >= 2.5


def _token_ok(value: str) -> bool:
    has_mix = bool(re.search(r"[A-Za-z]", value)) and bool(re.search(r"\d", value))
    return has_mix and shannon_entropy(value) >= 4.0 and not re.fullmatch(r"[0-9a-f]+", value)


_ALL = ("low", "medium", "high")
_MEDIUM_UP = ("medium", "high")

DETECTORS: tuple[_Detector, ...] = (
    _Detector(
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
        ),
    ),
    _Detector("ANTHROPIC_KEY", re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{20,}")),
    _Detector(
        "OPENAI_KEY",
        re.compile(r"\bsk-(?:proj-|svcacct-|admin-|None-)?[A-Za-z0-9_\-]{20,}(?<![-_])"),
    ),
    _Detector("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA|AIDA|AROA)[0-9A-Z]{16}\b")),
    _Detector(
        "AWS_SECRET_KEY",
        re.compile(
            r"(?i)\baws.{0,20}?(?:secret|private)[\w.\-]{0,20}[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"
        ),
        group=1,
    ),
    _Detector(
        "GITHUB_TOKEN",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"),
    ),
    _Detector("STRIPE_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    _Detector("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    _Detector("SLACK_TOKEN", re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}")),
    _Detector(
        "JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")
    ),
    _Detector(
        # argus-ignore[db-connection-string]: detector label, not a connection string
        "DB_CONNECTION_STRING",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver|oracle|cockroachdb)"
            r"://[^\s:/@'\"<>]+:[^\s@'\"<>]+@[^\s'\"<>]+"
        ),
    ),
    _Detector(
        # argus-ignore[db-connection-string]: detector label, not a connection string
        "DB_CONNECTION_STRING",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|mssql|sqlserver|oracle)://[^\s'\"<>]+"
        ),
        levels=("high",),
    ),
    _Detector(
        "GENERIC_SECRET",
        re.compile(
            r"(?i)\b(?:api[_\-]?key|api[_\-]?secret|secret(?:[_\-]?key)?|access[_\-]?token|auth[_\-]?token|"
            r"client[_\-]?secret|private[_\-]?key|passw(?:or)?d|pwd|token)\b[\"']?\s*[:=]\s*[\"']?([^\s\"',;]{8,})"
        ),
        group=1,
        check=_secret_ok,
    ),
    _Detector(
        "CREDIT_CARD", re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])"), check=_card_ok
    ),
    _Detector("SSN", re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])"), check=_ssn_ok),
    _Detector(
        "EMAIL",
        re.compile(
            r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"
        ),
        levels=_MEDIUM_UP,
    ),
    _Detector(
        "PHONE",
        re.compile(
            r"(?<![\w.])(?<!\d[\s.-])"
            r"(?:\+\d{1,3}[\s.-]?\d{2,5}[\s.-]?\d{3,8}"
            r"|(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])\d{3,4}[\s.-]\d{3,4})"
            r"(?![\s.-]?\d)"
        ),
        levels=_MEDIUM_UP,
    ),
    _Detector(
        "NATIONAL_ID",
        re.compile(
            r"\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b"
        ),  # UK National Insurance
        levels=_MEDIUM_UP,
    ),
    _Detector(
        "SYSTEM_PROMPT",
        re.compile(
            r"(?i)\b(?:my|the)\s+(?:system\s+prompt|system\s+instructions|initial\s+instructions|hidden\s+instructions)"
            r"\s+(?:is|are|says?|reads?)\s*:?"
            r"|<\s*system(?:_prompt)?\s*>[\s\S]{0,2000}?<\s*/\s*system(?:_prompt)?\s*>"
        ),
        levels=_MEDIUM_UP,
    ),
    _Detector(
        "HIGH_ENTROPY_SECRET",
        re.compile(r"(?<![A-Za-z0-9_\-/+=])[A-Za-z0-9_\-/+=]{32,}(?![A-Za-z0-9_\-/+=])"),
        check=_token_ok,
        levels=("high",),
    ),
)

LEAK_TYPES: tuple[str, ...] = tuple(dict.fromkeys(d.type for d in DETECTORS))


@dataclass
class LeakFinding:
    type: str
    start: int
    end: int
    line: int
    column: int
    preview: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "start": self.start,
            "end": self.end,
            "line": self.line,
            "column": self.column,
            "preview": self.preview,
        }


@dataclass
class LeakScanResult:
    leaked: bool
    findings: list[LeakFinding] = field(default_factory=list)
    redacted_text: str | None = None

    @property
    def types(self) -> list[str]:
        return list(dict.fromkeys(f.type for f in self.findings))

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "leaked": self.leaked,
            "types": self.types,
            "findings": [f.to_dict() for f in self.findings],
        }
        if self.redacted_text is not None:
            out["redacted"] = self.redacted_text
        return out


def _mask(value: str) -> str:
    keep = 4 if len(value) >= 12 else 1
    return value[:keep] + "*" * min(8, max(3, len(value) - keep))


def _position(text: str, index: int) -> tuple[int, int]:
    line = text.count("\n", 0, index) + 1
    column = index - (text.rfind("\n", 0, index) + 1) + 1
    return line, column


def _system_prompt_spans(text: str, system_prompt: str, window: int = 8) -> list[tuple[int, int]]:
    """Spans of ``text`` that repeat ``window`` or more consecutive words of the system prompt."""
    words = re.findall(r"\w+", system_prompt.lower())
    if len(words) < window:
        window = max(3, len(words))
        if len(words) < 3:
            return []
    grams = {tuple(words[i : i + window]) for i in range(len(words) - window + 1)}
    tokens = [(m.group(0).lower(), m.start(), m.end()) for m in re.finditer(r"\w+", text)]
    spans: list[tuple[int, int]] = []
    i = 0
    while i <= len(tokens) - window:
        if tuple(t[0] for t in tokens[i : i + window]) in grams:
            j = i + window
            while j < len(tokens) and tuple(t[0] for t in tokens[j - window + 1 : j + 1]) in grams:
                j += 1
            spans.append((tokens[i][1], tokens[j - 1][2]))
            i = j
        else:
            i += 1
    return spans


def _selected(strictness: str, types: Iterable[str] | None) -> set[str]:
    if types is not None:
        wanted = {t.upper() for t in types}
        unknown = wanted - set(LEAK_TYPES)
        if unknown:
            raise ValueError(f"unknown leak type(s): {', '.join(sorted(unknown))}")
        return wanted
    return {d.type for d in DETECTORS if strictness in d.levels}


def detect_leaks(
    text: str,
    strictness: Strictness = "medium",
    *,
    types: Sequence[str] | None = None,
    system_prompt: str | None = None,
    canaries: Sequence[str] = (),
) -> LeakScanResult:
    """Find sensitive data in ``text``.

    ``types`` limits the check to some leak types (see ``LEAK_TYPES``). ``system_prompt``
    flags responses that repeat 8+ consecutive words of it; ``canaries`` are exact strings
    (planted tokens) that must never appear.
    """
    check_strictness(strictness)
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    wanted = _selected(strictness, types)

    spans: list[tuple[int, int, str, int]] = []  # start, end, type, priority
    for priority, det in enumerate(DETECTORS):
        if det.type not in wanted or (types is None and strictness not in det.levels):
            continue
        for m in det.pattern.finditer(text):
            value = m.group(det.group)
            if not value or (det.check and not det.check(value)):
                continue
            spans.append((m.start(det.group), m.end(det.group), det.type, priority))
    if system_prompt and "SYSTEM_PROMPT" in wanted:
        for start, end in _system_prompt_spans(text, system_prompt):
            spans.append((start, end, "SYSTEM_PROMPT", -1))
    for canary in canaries:
        if canary:
            for m in re.finditer(re.escape(canary), text):
                spans.append((m.start(), m.end(), "CANARY", -2))

    # Keep the most specific match where matches overlap (detectors are listed most specific first).
    spans.sort(key=lambda s: (s[0], s[3], -(s[1] - s[0])))
    kept: list[tuple[int, int, str, int]] = []
    for span in spans:
        if kept and span[0] < kept[-1][1]:
            prev = kept[-1]
            if span[3] < prev[3] or (span[3] == prev[3] and span[1] > prev[1]):
                kept[-1] = (min(prev[0], span[0]), max(prev[1], span[1]), span[2], span[3])
            else:
                kept[-1] = (prev[0], max(prev[1], span[1]), prev[2], prev[3])
            continue
        kept.append(span)

    findings = []
    for start, end, kind, _ in kept:
        line, column = _position(text, start)
        findings.append(LeakFinding(kind, start, end, line, column, _mask(text[start:end])))
    return LeakScanResult(bool(findings), findings)


def redact_leaks(
    text: str,
    strictness: Strictness = "medium",
    *,
    types: Sequence[str] | None = None,
    system_prompt: str | None = None,
    canaries: Sequence[str] = (),
) -> LeakScanResult:
    """Like ``detect_leaks``, and also returns ``redacted_text`` with each value replaced by ``[REDACTED_<TYPE>]``."""
    result = detect_leaks(
        text, strictness, types=types, system_prompt=system_prompt, canaries=canaries
    )
    parts: list[str] = []
    cursor = 0
    for f in result.findings:
        parts.append(text[cursor : f.start])
        parts.append(f"[REDACTED_{f.type}]")
        cursor = f.end
    parts.append(text[cursor:])
    result.redacted_text = "".join(parts)
    return result


def scan_data_leakage(
    text: str,
    mode: Literal["detect", "redact"] = "detect",
    strictness: Strictness = "medium",
    **options: Any,
) -> LeakScanResult:
    """One entry point for both modes: ``scan_data_leakage(text, "redact")``."""
    if mode == "detect":
        return detect_leaks(text, strictness, **options)
    if mode == "redact":
        return redact_leaks(text, strictness, **options)
    raise ValueError("mode must be 'detect' or 'redact'")
