"""`argus fix rls` (remediation/supabase_rls.py).

The cases live in fixtures/rls_fix_samples.json, which the npm suite
(packages/npm/tests/fix-rls.test.ts) reads too, so both packages write the same migration.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from argus.cli import main
from argus.remediation.supabase_rls import migration_path, migration_sql, plan

CASES = json.loads((Path(__file__).parent / "fixtures" / "rls_fix_samples.json").read_text())


def _project(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_plan(tmp_path: Path, case: dict) -> None:
    plans = plan(_project(tmp_path, case["files"]))
    got = [
        {
            "table": p.table,
            "owner": p.owner,
            "has_policies": p.has_policies,
            "text_owner": p.text_owner,
        }
        for p in plans
    ]
    assert got == case["expect"]


def test_owner_policies_cover_every_command(tmp_path: Path) -> None:
    sql = migration_sql(plan(_project(tmp_path, CASES[0]["files"])))
    assert "alter table public.todos enable row level security;" in sql
    for command in ("select", "insert", "update", "delete"):
        assert f"for {command} to authenticated" in sql
    assert "with check ((select auth.uid()) = user_id)" in sql


def test_no_policy_for_tables_without_an_owner_or_with_policies(tmp_path: Path) -> None:
    for case in (CASES[4], CASES[5]):
        root = tmp_path / case["name"].replace(" ", "-")
        sql = migration_sql(plan(_project(root, case["files"])))
        assert "enable row level security;" in sql
        assert not [line for line in sql.splitlines() if line.startswith("create policy")]


def test_text_owner_gets_jwt_sub_example(tmp_path: Path) -> None:
    sql = migration_sql(plan(_project(tmp_path, CASES[3]["files"])))
    assert "auth.jwt() ->> 'sub'" in sql
    assert not [line for line in sql.splitlines() if line.startswith("create policy")]


def test_migration_path_uses_supabase_timestamp_format(tmp_path: Path) -> None:
    assert migration_path(tmp_path) is None
    (tmp_path / "supabase").mkdir()
    when = datetime(2026, 12, 7, 9, 30, 5, tzinfo=timezone.utc)
    assert migration_path(tmp_path, when) == (
        tmp_path / "supabase" / "migrations" / "20261207093005_argus_enable_rls.sql"
    )


def test_cli_previews_by_default_and_writes_with_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(tmp_path, CASES[0]["files"])
    before = sorted((root / "supabase" / "migrations").iterdir())
    assert main(["fix", "rls", str(root)]) == 0
    out = capsys.readouterr()
    assert "create policy" in out.out and "Preview only" in out.err
    assert sorted((root / "supabase" / "migrations").iterdir()) == before

    assert main(["fix", "rls", str(root), "--write"]) == 0
    written = [p for p in (root / "supabase" / "migrations").iterdir() if p not in before]
    assert len(written) == 1 and written[0].name.endswith("_argus_enable_rls.sql")
    assert "enable row level security" in written[0].read_text()


def test_cli_never_overwrites(tmp_path: Path) -> None:
    root = _project(tmp_path, CASES[0]["files"])
    dest = tmp_path / "out.sql"
    dest.write_text("keep me")
    assert main(["fix", "rls", str(root), "--output", str(dest)]) == 2
    assert dest.read_text() == "keep me"


def test_cli_nothing_to_fix(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _project(tmp_path, CASES[6]["files"])
    assert main(["fix", "rls", str(root)]) == 0
    assert "Nothing to fix" in capsys.readouterr().err
