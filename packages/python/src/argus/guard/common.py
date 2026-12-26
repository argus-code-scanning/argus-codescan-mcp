"""Shared types for the runtime guards."""

from __future__ import annotations

from typing import Literal

Strictness = Literal["low", "medium", "high"]
STRICTNESS_LEVELS: tuple[str, ...] = ("low", "medium", "high")


def check_strictness(value: str) -> None:
    if value not in STRICTNESS_LEVELS:
        raise ValueError(f"strictness must be one of {', '.join(STRICTNESS_LEVELS)}, not {value!r}")


def luhn_valid(digits: str) -> bool:
    """True if ``digits`` (0-9 only) passes the Luhn checksum used by card numbers."""
    if not (digits.isascii() and digits.isdigit()):
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        digit = int(char)
        if index % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def shannon_entropy(value: str) -> float:
    """Bits of entropy per character."""
    import math
    from collections import Counter

    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())
