"""`argus fix rls`: write the migration that turns Row Level Security on.

The vibe check (vibe-supabase-table-without-rls) finds public Supabase tables that no
migration protects. This builds one new migration for them:

- every table gets `enable row level security`;
- a table with an owner column (a uuid that references auth.users, or a uuid column named
  user_id / owner_id / created_by / author_id) also gets owner-only policies, so a signed-in
  user can read and change only their own rows;
- a table without one, or one that already has policies, only gets RLS turned on. With no
  policy, only the service role can read or write it, so the migration lists the choices as
  comments for the developer.

Nothing is written unless asked (--write), and an existing file is never overwritten. The
npm package has the same logic (packages/npm/src/fix/supabase-rls.ts); both are tested
against tests/fixtures/rls_fix_samples.json.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from argus.tools.vibe_checks import TableWithoutRls, _read, discover, tables_without_rls

OWNER_NAMES = ("user_id", "owner_id", "created_by", "author_id")
_AUTH_USERS = re.compile(r"\breferences\s+auth\s*\.\s*users\b", re.I)
_TABLE_FK = re.compile(
    r"^\s*(?:constraint\s+\S+\s+)?foreign\s+key\s*\(\s*\"?(\w+)\"?\s*\)\s*references\s+auth\s*\.\s*users\b",
    re.I,
)
_TABLE_LEVEL = re.compile(
    r"^\s*(?:constraint|primary\s+key|unique|check|foreign\s+key|exclude)\b", re.I
)
_COLUMN = re.compile(r"^\s*\"?(\w+)\"?\s+(\w+)", re.I)


@dataclass
class RlsPlan:
    table: str
    file: str
    line: int
    owner: str | None
    has_policies: bool
    text_owner: str | None = None  # user_id etc. that isn't a uuid (Clerk, Auth0 ids)


def _body(text: str, start: int) -> str:
    """The column list of the CREATE TABLE at `start`: the text inside its outer parentheses."""
    open_at = text.find("(", start)
    if open_at < 0:
        return ""
    depth = 0
    quote = ""
    for i in range(open_at, len(text)):
        ch = text[i]
        if quote:
            if ch == quote:
                quote = ""
            continue
        if ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_at + 1 : i]
    return ""


def _split_top_level(body: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    for ch in re.sub(r"--[^\n]*", "", body):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))
    return [p.strip() for p in parts if p.strip()]


def _columns(body: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in _split_top_level(body):
        if _TABLE_LEVEL.match(part):
            continue
        m = _COLUMN.match(part)
        if m:
            out[m.group(1).lower()] = m.group(2).lower()
    return out


def text_owner_column(body: str) -> str | None:
    """An owner-named column that isn't a uuid, e.g. user_id text holding a Clerk id."""
    columns = _columns(body)
    return next((n for n in OWNER_NAMES if n in columns and columns[n] != "uuid"), None)


def owner_column(body: str) -> str | None:
    """The column that says which signed-in user owns a row, or None."""
    columns: dict[str, str] = {}
    for part in _split_top_level(body):
        fk = _TABLE_FK.match(part)
        if fk:
            return fk.group(1).lower()
        if _TABLE_LEVEL.match(part):
            continue
        m = _COLUMN.match(part)
        if not m:
            continue
        name, kind = m.group(1).lower(), m.group(2).lower()
        if _AUTH_USERS.search(part):
            return name
        columns[name] = kind
    # By name only when it is a uuid: auth.uid() is a uuid, and a text user_id usually holds
    # another provider's id (Clerk, Auth0), where these policies would lock everyone out.
    return next((n for n in OWNER_NAMES if columns.get(n) == "uuid"), None)


def plan(target: str | Path) -> list[RlsPlan]:
    project = discover(Path(target))
    missing = tables_without_rls(project)
    sql = "\n".join(_read(p) for p in project.files if p.suffix.lower() == ".sql")
    return [_plan_one(t, sql) for t in missing]


def _plan_one(t: TableWithoutRls, all_sql: str) -> RlsPlan:
    text = _read(t.path)
    body = _body(text, t.offset)
    owner = owner_column(body)
    policy = re.compile(
        rf"\bcreate\s+policy\b[^;]*?\bon\s+(?:\"?public\"?\s*\.\s*)?\"?{re.escape(t.table)}\"?(?![\w$])",
        re.I,
    )
    return RlsPlan(
        table=t.table,
        file=t.file,
        line=t.line,
        owner=owner,
        has_policies=bool(policy.search(all_sql)),
        text_owner=None if owner else text_owner_column(body),
    )


def migration_sql(plans: list[RlsPlan]) -> str:
    out = [
        "-- Turn on Row Level Security for public tables that don't have it.",
        "-- Written by Argus (fix rls). Read it before you apply it: owner policies assume the",
        "-- column named below holds the id of the signed-in Supabase user (auth.uid()).",
        "",
    ]
    for p in plans:
        t = f"public.{p.table}"
        out += [
            f"-- {t} (created in {p.file}:{p.line})",
            f"alter table {t} enable row level security;",
        ]
        if p.has_policies:
            out += ["-- It already has policies in your migrations; they apply once RLS is on.", ""]
            continue
        if p.owner:
            who = f"(select auth.uid()) = {p.owner}"
            out += [
                f'create policy "{p.table}: owners can read" on {t}',
                f"  for select to authenticated using ({who});",
                f'create policy "{p.table}: owners can insert" on {t}',
                f"  for insert to authenticated with check ({who});",
                f'create policy "{p.table}: owners can update" on {t}',
                f"  for update to authenticated using ({who}) with check ({who});",
                f'create policy "{p.table}: owners can delete" on {t}',
                f"  for delete to authenticated using ({who});",
                "",
            ]
            continue
        if p.text_owner:
            c = p.text_owner
            out += [
                f"-- {c} isn't a uuid, so it probably holds another sign-in provider's id (Clerk,",
                "-- Auth0) and auth.uid() won't match it. No policy is added: until you add one, only",
                "-- the service role (your server) can read or write this table. If your provider's",
                "-- user id is in the JWT's sub claim, this keeps rows private to their owner:",
                f'-- create policy "{p.table}: owners only" on {t} for all to authenticated',
                f"--   using ((select auth.jwt() ->> 'sub') = {c}) with check ((select auth.jwt() ->> 'sub') = {c});",
                "",
            ]
            continue
        out += [
            "-- No owner column found, so no policy is added: until you add one, only the service",
            "-- role (your server) can read or write this table. Pick what fits:",
            f'-- create policy "{p.table}: anyone can read" on {t} for select to anon, authenticated using (true);',
            f'-- create policy "{p.table}: signed-in users can read" on {t} for select to authenticated using (true);',
            "",
        ]
    return "\n".join(out).rstrip() + "\n"


def migration_path(root: Path, now: datetime | None = None) -> Path | None:
    """supabase/migrations/<timestamp>_argus_enable_rls.sql, when the project has a supabase/ folder."""
    base = root if root.is_dir() else root.parent
    supabase = base / "supabase"
    if not supabase.is_dir():
        return None
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%d%H%M%S")
    return supabase / "migrations" / f"{stamp}_argus_enable_rls.sql"
