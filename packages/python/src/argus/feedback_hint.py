"""One line after a scan in a terminal, asking how it went.

Shown at most once a week, never in CI, never for JSON or SARIF output, and never when stdout
or stderr is piped. Nothing is sent anywhere: it is only a link. ARGUS_NO_FEEDBACK=1 turns it
off for good. The npm package does the same (packages/npm/src/feedback-hint.ts).
"""

from __future__ import annotations

import os
import sys
import time
from collections.abc import Mapping
from pathlib import Path

FEEDBACK_URL = "https://code-scan.arestechub.com/feedback"
WEEK_SECONDS = 7 * 24 * 60 * 60
_TEXT_FORMATS = {"markdown", "table"}


def _on(value: str | None) -> bool:
    return value is not None and value not in ("", "0") and value.lower() != "false"


def should_show(
    env: Mapping[str, str],
    *,
    stdout_tty: bool,
    stderr_tty: bool,
    fmt: str,
    now: float,
    last_shown: float | None,
) -> bool:
    if _on(env.get("ARGUS_NO_FEEDBACK")) or _on(env.get("CI")) or env.get("GITHUB_ACTIONS"):
        return False
    if not (stdout_tty and stderr_tty) or fmt not in _TEXT_FORMATS:
        return False
    return last_shown is None or now - last_shown >= WEEK_SECONDS


def _state_file(env: Mapping[str, str]) -> Path:
    base = env.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "argus" / "feedback-hint"


def maybe_show(fmt: str, env: Mapping[str, str] | None = None) -> None:
    """Print the hint to stderr when it is due. Never raises."""
    try:
        env = os.environ if env is None else env
        path = _state_file(env)
        try:
            last_shown: float | None = float(path.read_text().strip())
        except (OSError, ValueError):
            last_shown = None
        now = time.time()
        if not should_show(
            env,
            stdout_tty=sys.stdout.isatty(),
            stderr_tty=sys.stderr.isatty(),
            fmt=fmt,
            now=now,
            last_shown=last_shown,
        ):
            return
        print(f"\nWas this scan useful? Tell us in 30 seconds: {FEEDBACK_URL}", file=sys.stderr)
        print("(Shown once a week. Hide it with ARGUS_NO_FEEDBACK=1.)", file=sys.stderr)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(str(int(now)))
    except Exception:  # noqa: BLE001 - a hint must never break a scan
        return
