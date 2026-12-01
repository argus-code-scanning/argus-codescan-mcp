"""Built-in PCI-DSS cardholder-data exposure heuristic scanner."""

from __future__ import annotations

import logging
import re
from pathlib import Path

from argus_languages.models import Severity as LangSeverity
from argus_languages.rules_loader import load_rules_from_files
from argus_languages.scanner import scan_path as _scan_path

from argus.models import Finding, ScanResult, ScanType, Severity
from argus.utils import luhn_valid

logger = logging.getLogger(__name__)

_SEV_MAP = {
    LangSeverity.CRITICAL: Severity.CRITICAL,
    LangSeverity.HIGH: Severity.HIGH,
    LangSeverity.MEDIUM: Severity.MEDIUM,
    LangSeverity.MODERATE: Severity.MEDIUM,
    LangSeverity.LOW: Severity.LOW,
    LangSeverity.INFO: Severity.INFO,
}

PCI_RULE_FILES = ("pci-dss.yaml", "pci-pan.yaml")

# pci-pan-in-source (pci-pan.yaml) only marks a candidate. A YAML rule can't run a
# checksum, so a match is kept only if a number the rule matched on that line passes Luhn
# and isn't a well-known test card, and only outside test and docs paths.
# #292: Luhn alone is not enough either - centred coordinates, long numeric IDs and
# millisecond timestamps Luhn-pass by chance. A kept candidate also needs card context:
# card-typical grouping (4-4-4-4, Amex 4-6-5), a card-ish key on the line (card|pan|
# cc_num|credit|payment|cardNumber, or a network brand), or a data-file path
# (.csv/.json/.sql and friends) where real cards actually end up.
_PAN_RULE_ID = "pci-pan-in-source"
_PAN_SKIP_CONTEXTS = frozenset({"test", "docs"})
_KNOWN_TEST_PANS = frozenset(
    {
        "4111111111111111",
        "4242424242424242",
        "4012888888881881",
        "4000056655665556",
        "5555555555554444",
        "5105105105105100",
        "2223003122003222",
        "378282246310005",
        "371449635398431",
        "6011111111111117",
        "6011000990139424",
    }
)
# Data files where real cardholder data lands (seeds, fixtures, dumps, exports): card
# context is not required there - #292 keeps the current behaviour for data files.
_PAN_DATA_SUFFIXES = frozenset(
    {".json", ".yaml", ".yml", ".csv", ".tsv", ".sql", ".xml", ".properties", ".ini", ".toml"}
)
# Card-ish words near the match: assignments, object keys, log lines, error text. The
# line is split into words first so camelCase (creditCard, customerCard), snake_case,
# kebab-case and UPPER_CASE all count, while "discard", "company" or "expand" do not.
_PAN_CONTEXT_WORDS = frozenset(
    {
        "card", "cards", "cardholder", "cardnumber", "cardnum", "cardno", "creditcard",
        "credit", "payment", "payments", "pan", "cc", "ccnum", "ccnumber",
        "amex", "visa", "mastercard", "discover", "diners", "jcb", "unionpay",
    }
)  # fmt: skip
_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
# 4-4-4-4 grouping (16-digit networks) or Amex 4-6-5: the separators a human, a payment
# form or a template prints. A bare unseparated run is not card formatting.
_PAN_GROUPED = re.compile(r"\d{4,6}(?:[ -]\d{4,6}){1,4}")


def _pan_length_ok(digits: str) -> bool:
    """The lengths each network issues (#292): Amex 15, Mastercard 16, Visa 13/16/19,
    Discover 16-19. pci-pan.yaml only matches those prefixes."""
    if digits[:2] in {"34", "37"}:
        return len(digits) == 15
    if digits[0] == "4":
        return len(digits) in {13, 16, 19}
    if digits[0] == "6":
        return 16 <= len(digits) <= 19
    return len(digits) == 16


def _has_card_word(line: str) -> bool:
    return any(w.lower() in _PAN_CONTEXT_WORDS for w in _WORD.findall(line))


def _is_pan_data_file(path: Path) -> bool:
    name = path.name
    return path.suffix.lower() in _PAN_DATA_SUFFIXES or name == ".env" or name.startswith(".env.")


def _pan_has_card_context(path: Path, line: str, text: str) -> bool:
    """Card context for a Luhn-passing match: data file, grouping, or a card-ish key."""
    if _is_pan_data_file(path):
        return True
    if _PAN_GROUPED.fullmatch(text):
        return True
    return _has_card_word(line)


def _line_has_real_pan(
    pattern: re.Pattern[str],
    path: Path,
    line_no: int,
    cache: dict[Path, list[str]],
) -> bool:
    """Re-read the matched line and Luhn-check each number the rule pattern matched.

    A match is kept only when its number passes Luhn, is not a well-known test card,
    has the length its network issues (#292), and the line carries card context -
    unless the match sits in a data file, where real cards end up (#292).
    """
    if path not in cache:
        try:
            cache[path] = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            cache[path] = []
    lines = cache[path]
    if not 0 < line_no <= len(lines):
        return False
    line = lines[line_no - 1]
    for match in pattern.finditer(line):
        digits = re.sub(r"[ -]", "", match.group(0))
        if (
            digits not in _KNOWN_TEST_PANS
            and luhn_valid(digits)
            and _pan_length_ok(digits)
            and _pan_has_card_context(path, line, match.group(0))
        ):
            return True
    return False


async def run_pci_scan(target: str) -> ScanResult:
    """Scan for PCI-DSS cardholder-data exposure (CVV, PANs in logs or source, non-TLS)."""
    result = ScanResult(tool="argus-pci", scan_type=ScanType.PCI, target=target)

    try:
        rules = load_rules_from_files(PCI_RULE_FILES)
        if not rules:
            result.errors.append(
                "argus-pci error: no PCI-DSS rules loaded — the installed argus-languages "
                "does not include pci-dss.yaml. Upgrade argus-languages to get the PCI rule pack."
            )
            return result
        native = _scan_path(target, rules=rules)
    except Exception as exc:
        logger.exception("argus-pci scan failed")
        result.errors.append(f"argus-pci error: {exc}")
        return result

    pan_rule = next((rule for rule in rules if rule.id == _PAN_RULE_ID), None)
    root = Path(target)
    lines_cache: dict[Path, list[str]] = {}
    dropped = 0
    for item in native.findings:
        if item.rule_id == _PAN_RULE_ID and pan_rule is not None:
            path = root if root.is_file() else root / item.file
            if getattr(item, "context", "") in _PAN_SKIP_CONTEXTS or not _line_has_real_pan(
                pan_rule.pattern, path, item.line, lines_cache
            ):
                dropped += 1
                continue
        result.findings.append(
            Finding(
                title=item.title,
                severity=_SEV_MAP.get(item.severity, Severity.INFO),
                scan_type=ScanType.PCI,
                tool="argus-pci",
                file=item.file,
                line=item.line,
                description=item.description
                or "Heuristic PCI-DSS cardholder-data pattern (static analysis — not a QSA assessment)",
                rule_id=item.rule_id,
                data_classification=item.data_classification,
                confidence=getattr(item, "confidence", ""),
                context=getattr(item, "context", ""),
                fix_guidance=(
                    # argus-ignore[pci-cvv-storage]: advice text shown to users, not card data
                    "Remove or tokenize cardholder data. Never log PANs. Never store CVV/CVC "
                    "after authorization. Send card data only over HTTPS."
                ),
            )
        )

    result.errors.extend(native.errors)
    result.metadata.update(native.metadata)
    result.metadata["rule_pack"] = "pci-dss"
    result.metadata["rules_loaded"] = len(rules)
    result.metadata["pan_candidates_dropped"] = dropped
    return result
