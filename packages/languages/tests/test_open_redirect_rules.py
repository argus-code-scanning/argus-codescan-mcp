"""Open redirect rules (#196): request-controlled redirect destinations flagged, safe ones quiet.

The cases live in fixtures/open_redirect_samples.json (the npm scanner's test reads this same
file) so the samples don't trip Argus's own scan of this repository. A case may also say
which confidence to expect, and whether a guard in the file should have lowered it.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from argus_languages.scanner import scan_path

CASES = json.loads((Path(__file__).parent / "fixtures" / "open_redirect_samples.json").read_text())
OPEN_REDIRECT_IDS = {
    "js-open-redirect-express",
    "python-open-redirect-flask",
    "python-open-redirect-django",
    "java-open-redirect-spring",
    "csharp-open-redirect-aspnet",
    "ruby-open-redirect-rails",
    "go-open-redirect",
}
GUARD_NOTE = "the file has a guard for this"


@pytest.mark.parametrize("case", CASES, ids=lambda c: f"{c['file']}: {c['code'][:50]}")
def test_open_redirect_rules(tmp_path: Path, case: dict[str, str | bool | None]) -> None:
    (tmp_path / str(case["file"])).write_text(f"{case['code']}\n")
    findings = [f for f in scan_path(tmp_path).findings if f.rule_id in OPEN_REDIRECT_IDS]
    assert sorted({f.rule_id for f in findings}) == ([case["rule"]] if case["rule"] else [])
    if "confidence" in case:
        assert {f.confidence for f in findings} == {case["confidence"]}
    if "guarded" in case:
        assert {GUARD_NOTE in f.description for f in findings} == {case["guarded"]}
