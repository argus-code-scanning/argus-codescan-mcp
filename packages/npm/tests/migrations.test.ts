import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { runNativeSast } from "../src/scanners/native-sast.js";

// Risky database migration rules (migrations.yaml in argus-languages, #321). The cases are
// shared with packages/languages/tests/test_migration_rules.py so both engines agree.
interface Case {
  name: string;
  path: string;
  text: string;
  expect: Record<string, number[]>;
}

const CASES: Case[] = JSON.parse(
  readFileSync(
    join(__dirname, "..", "..", "languages", "tests", "fixtures", "migration_samples.json"),
    "utf8",
  ),
);
const RULE_IDS = new Set([
  "migration-hardcoded-schema",
  "migration-drops-integrity-rule",
  "migration-sql-drops-integrity-rule",
]);

async function scan(path: string, text: string) {
  const dir = mkdtempSync(join(tmpdir(), "argus-mig-"));
  mkdirSync(join(dir, dirname(path)), { recursive: true });
  writeFileSync(join(dir, path), text);
  return (await runNativeSast(dir)).findings;
}

describe("risky database migrations", () => {
  it.each(CASES.map((c) => [c.name, c] as const))("%s", async (_name, c) => {
    const found: Record<string, number[]> = {};
    for (const f of await scan(c.path, c.text)) {
      if (!f.ruleId || !RULE_IDS.has(f.ruleId)) continue;
      (found[f.ruleId] ??= []).push(f.line ?? 0);
    }
    for (const lines of Object.values(found)) lines.sort((a, b) => a - b);
    expect(found).toEqual(c.expect);
  });

  it("lowers confidence when a single-file SQL migration has a goose Down section", async () => {
    const findings = await scan(
      "db/migrations/00002_orders.sql",
      '-- +goose Up\nSELECT 1;\n-- +goose Down\nALTER TABLE "orders" DROP CONSTRAINT "orders_total_check";\n',
    );
    const drops = findings.filter((f) => f.ruleId === "migration-sql-drops-integrity-rule");
    expect(drops.map((f) => [f.line, f.confidence])).toEqual([[4, "low"]]);
  });
});
