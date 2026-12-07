/**
 * Open redirect rules (#196). The rules themselves are generated from open-redirect.yaml by
 * scripts/sync-shared-rules.mjs, so this runs the same ids and cases as argus-languages
 * tests/test_open_redirect_rules.py and also checks the patterns behave the same under Node.
 */
import { readFileSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { runNativeSast } from "../src/scanners/native-sast.js";

let root: string;
beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "argus-open-redirect-"));
});
afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

const OPEN_REDIRECT = new Set(["csharp-open-redirect-aspnet", "go-open-redirect", "java-open-redirect-spring", "js-open-redirect-express", "python-open-redirect-django", "python-open-redirect-flask", "ruby-open-redirect-rails"]);
// The same file argus-languages tests read, so there is one list of cases to keep. It is JSON
// so the samples don't trip Argus's own scan.
// A case may also say which confidence to expect, and whether a guard in the file lowered it.
const CASES: { file: string; code: string; rule: string | null; confidence?: string; guarded?: boolean }[] = JSON.parse(
  readFileSync(new URL("../../languages/tests/fixtures/open_redirect_samples.json", import.meta.url), "utf8"),
);
const GUARD_NOTE = "the file has a guard for this";

describe("open redirect", () => {
  it.each(CASES)("$file: $code", async ({ file, code, rule, confidence, guarded }) => {
    await writeFile(join(root, file), `${code}\n`);
    const findings = (await runNativeSast(root)).findings.filter((f) => OPEN_REDIRECT.has(f.ruleId ?? ""));
    expect([...new Set(findings.map((f) => f.ruleId ?? ""))].sort()).toEqual(rule ? [rule] : []);
    if (confidence !== undefined) {
      expect([...new Set(findings.map((f) => f.confidence))]).toEqual([confidence]);
    }
    if (guarded !== undefined) {
      expect([...new Set(findings.map((f) => (f.description ?? "").includes(GUARD_NOTE)))]).toEqual([guarded]);
    }
  });
});
