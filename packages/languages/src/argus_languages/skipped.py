"""Files a scan was expected to read but did not, so a clean result can say what it covered (#420).

argus-codescan keeps the same reasons and depth limit in ``packages/npm/src/scanners/skipped.ts``;
tests in both packages fail when the two differ.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

# Folders nested deeper than this below the scan root are not entered.
MAX_SCAN_DEPTH = 16

UNREADABLE = "unreadable"
TOO_DEEP = "too-deep"
SYMLINK = "symlink"
NOT_A_REGULAR_FILE = "not-a-regular-file"
OUTSIDE_ROOT = "outside-root"
TOO_LARGE = "too-large"

SKIP_REASONS = (UNREADABLE, TOO_DEEP, SYMLINK, NOT_A_REGULAR_FILE, OUTSIDE_ROOT, TOO_LARGE)

_MAX_LISTED_IN_TEXT = 10


class SkipLog:
    """Skipped paths of one scan, each path and reason once.

    ``ignored`` counts what the ignore lists leave out on purpose (``node_modules``, hidden
    folders): those are never listed.
    """

    def __init__(self) -> None:
        self._entries: set[tuple[str, str]] = set()
        self.ignored = 0

    def add(self, path: str, reason: str) -> None:
        self._entries.add((path, reason))

    def extend(self, metadata: Mapping[str, Any]) -> None:
        """Take over the skipped files another scan of the same target reported."""
        for item in metadata.get("skipped_files", []):
            self.add(item["path"], item["reason"])
        self.ignored = max(self.ignored, metadata.get("ignored_count", 0))

    def to_metadata(self) -> dict[str, Any]:
        """Result metadata; empty when nothing was skipped, so such reports don't change."""
        if not self._entries:
            return {}
        return {
            "skipped_files": [
                {"path": path, "reason": reason} for path, reason in sorted(self._entries)
            ],
            "skipped_count": len(self._entries),
            "ignored_count": self.ignored,
        }


def skipped_line(metadata: Iterable[Mapping[str, Any]]) -> str:
    """One line for text output, from the metadata of every result; empty if nothing was skipped."""
    log = SkipLog()
    for item in metadata:
        log.extend(item)
    skipped = log.to_metadata().get("skipped_files", [])
    if not skipped:
        return ""
    shown = ", ".join(
        f"{_printable(item['path'])} ({item['reason'].replace('-', ' ')})"
        for item in skipped[:_MAX_LISTED_IN_TEXT]
    )
    more = len(skipped) - _MAX_LISTED_IN_TEXT
    noun = "path" if len(skipped) == 1 else "paths"
    return f"Skipped {len(skipped)} {noun} (not scanned by the built-in scanners): {shown}" + (
        f", +{more} more" if more > 0 else ""
    )


def _printable(path: str) -> str:
    """A file name can hold newlines or terminal escapes; keep the note on one plain line."""
    return "".join(char if char.isprintable() else "?" for char in path)
