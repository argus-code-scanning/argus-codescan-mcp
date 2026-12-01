"""Open redirect rules (#196): request-controlled redirect destinations flagged, safe ones quiet.

The cases live in fixtures/open_redirect_samples.json (the npm scanner's test uses the same
cases) so the samples don't trip Argus's own scan of this repository.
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


@pytest.mark.parametrize("case", CASES, ids=lambda c: f"{c['file']}: {c['code'][:50]}")
def test_open_redirect_rules(tmp_path: Path, case: dict[str, str | None]) -> None:
    (tmp_path / str(case["file"])).write_text(f"{case['code']}\n")
    found = sorted({f.rule_id for f in scan_path(tmp_path).findings} & OPEN_REDIRECT_IDS)
    assert found == ([case["rule"]] if case["rule"] else [])
