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
// Same cases as argus-languages, kept as JSON so the samples don't trip Argus's own scan.
const CASES: { file: string; code: string; rule: string | null }[] = JSON.parse(
  readFileSync(new URL("./fixtures/open_redirect_samples.json", import.meta.url), "utf8"),
);

describe("open redirect", () => {
  it.each(CASES)("$file: $code", async ({ file, code, rule }) => {
    await writeFile(join(root, file), `${code}\n`);
    const found = [...new Set((await runNativeSast(root)).findings.map((f) => f.ruleId ?? ""))]
      .filter((id) => OPEN_REDIRECT.has(id))
      .sort();
    expect(found).toEqual(rule ? [rule] : []);
  });
});
