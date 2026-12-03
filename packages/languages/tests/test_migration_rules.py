"""Risky database migration rules (migrations.yaml, #321).

The cases live in fixtures/migration_samples.json, which the npm suite
(packages/npm/tests/migrations.test.ts) reads too, so both engines are held to one answer.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from argus_languages.rules_loader import load_rules_from_files
from argus_languages.scanner import scan_directory

CASES = json.loads((Path(__file__).parent / "fixtures" / "migration_samples.json").read_text())
RULE_IDS = {r.id for r in load_rules_from_files(("migrations.yaml",))}


def test_every_rule_has_fix_guidance_and_paths() -> None:
    rules = load_rules_from_files(("migrations.yaml",))
    assert {r.id for r in rules} == {
        "migration-hardcoded-schema",
        "migration-drops-integrity-rule",
        "migration-sql-drops-integrity-rule",
    }
    assert all(r.fix_guidance and r.paths is not None for r in rules)


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_migration_case(tmp_path: Path, case: dict) -> None:
    target = tmp_path / case["path"]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(case["text"], encoding="utf-8")

    found: dict[str, list[int]] = {}
    for f in scan_directory(tmp_path).findings:
        if f.rule_id in RULE_IDS:
            found.setdefault(f.rule_id, []).append(f.line)

    assert {k: sorted(v) for k, v in found.items()} == case["expect"]


def test_paths_filter_uses_posix_separators() -> None:
    rules = load_rules_from_files(("migrations.yaml",))
    rule = next(r for r in rules if r.id == "migration-hardcoded-schema")
    assert rule.applies_to_path("src\\database\\migrations\\1-x.ts")
    assert not rule.applies_to_path("src\\services\\x.ts")


def test_goose_single_file_down_section_is_low_confidence(tmp_path: Path) -> None:
    target = tmp_path / "db" / "migrations" / "00002_orders.sql"
    target.parent.mkdir(parents=True)
    target.write_text(
        "-- +goose Up\nSELECT 1;\n-- +goose Down\n"
        'ALTER TABLE "orders" DROP CONSTRAINT "orders_total_check";\n'
    )
    found = [
        f
        for f in scan_directory(tmp_path).findings
        if f.rule_id == "migration-sql-drops-integrity-rule"
    ]
    assert [(f.line, f.confidence) for f in found] == [(4, "low")]
