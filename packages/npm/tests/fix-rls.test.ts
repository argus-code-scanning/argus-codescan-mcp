import { mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { migrationPath, migrationSql, plan, runFixCli } from "../src/fix/supabase-rls.js";

// `argus-codescan fix rls`. The cases are shared with packages/python/tests/test_fix_rls.py,
// so both packages write the same migration.
interface Case {
  name: string;
  files: Record<string, string>;
  expect: { table: string; owner: string | null; has_policies: boolean; text_owner: string | null }[];
}

const CASES: Case[] = JSON.parse(
  readFileSync(join(__dirname, "..", "..", "python", "tests", "fixtures", "rls_fix_samples.json"), "utf8"),
);

function project(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "argus-rls-"));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), text);
  }
  return root;
}

describe("fix rls", () => {
  it.each(CASES.map((c) => [c.name, c] as const))("%s", (_name, c) => {
    const got = plan(project(c.files)).map((p) => ({
      table: p.table,
      owner: p.owner,
      has_policies: p.hasPolicies,
      text_owner: p.textOwner,
    }));
    expect(got).toEqual(c.expect);
  });

  it("owner policies cover every command", () => {
    const sql = migrationSql(plan(project(CASES[0].files)));
    expect(sql).toContain("alter table public.todos enable row level security;");
    for (const command of ["select", "insert", "update", "delete"]) {
      expect(sql).toContain(`for ${command} to authenticated`);
    }
    expect(sql).toContain("with check ((select auth.uid()) = user_id)");
  });

  it("adds no policy without an owner, with existing policies, or for a text owner", () => {
    for (const c of [CASES[3], CASES[4], CASES[5]]) {
      const sql = migrationSql(plan(project(c.files)));
      expect(sql).toContain("enable row level security;");
      expect(sql.split("\n").filter((l) => l.startsWith("create policy"))).toEqual([]);
    }
    expect(migrationSql(plan(project(CASES[3].files)))).toContain("auth.jwt() ->> 'sub'");
  });

  it("uses the Supabase migration timestamp format", () => {
    const root = mkdtempSync(join(tmpdir(), "argus-rls-"));
    expect(migrationPath(root)).toBeNull();
    mkdirSync(join(root, "supabase"));
    expect(migrationPath(root, new Date(Date.UTC(2026, 11, 7, 9, 30, 5)))).toBe(
      join(root, "supabase", "migrations", "20261207093005_argus_enable_rls.sql"),
    );
  });

  it("previews by default, writes with --write, never overwrites", () => {
    const root = project(CASES[0].files);
    const dir = join(root, "supabase", "migrations");
    const before = readdirSync(dir);
    expect(runFixCli(["rls", root])).toBe(0);
    expect(readdirSync(dir)).toEqual(before);
    expect(runFixCli(["rls", root, "--write"])).toBe(0);
    const added = readdirSync(dir).filter((f) => !before.includes(f));
    expect(added).toHaveLength(1);
    expect(readFileSync(join(dir, added[0]), "utf8")).toContain("enable row level security");
    // The new migration turns RLS on, so a second run has nothing left to do.
    expect(runFixCli(["rls", root])).toBe(0);
    expect(plan(root)).toEqual([]);

    const fresh = project(CASES[0].files);
    const out = join(fresh, "keep.sql");
    writeFileSync(out, "keep me");
    expect(runFixCli(["rls", fresh, "--output", out])).toBe(2);
    expect(readFileSync(out, "utf8")).toBe("keep me");
  });
});
