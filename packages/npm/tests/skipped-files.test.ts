/** Files a scan could not look at are listed with a reason (#420). */
import { execa } from "execa";
import { execFileSync } from "node:child_process";
import {
  chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runReview } from "../src/review.js";
import { runReviewCli } from "../src/review-cli.js";
import { runNativeSast } from "../src/scanners/native-sast.js";
import { runPiiScan } from "../src/scanners/privacy.js";
import { buildReport, formatRuleGroups, formatTable, printScanReport } from "../src/scanners/report.js";
import { runPatternSecrets } from "../src/scanners/secrets.js";
import { MAX_SCAN_DEPTH, SKIP_REASONS, SkipLog, skippedLine } from "../src/scanners/skipped.js";
import type { ScanResult } from "../src/scanners/types.js";

// Names that fail with EACCES, so "unreadable" is tested on every platform and as root.
const denied = vi.hoisted(() => new Set<string>());
vi.mock("node:fs", async (importOriginal) => {
  const fs = await importOriginal<typeof import("node:fs")>();
  const guard = <T extends (...args: never[]) => unknown>(fn: T): T =>
    ((...args: Parameters<T>) => {
      const name = String(args[0]).split(/[\\/]/).pop() ?? "";
      if (denied.has(name)) throw Object.assign(new Error("EACCES"), { code: "EACCES" });
      return fn(...args);
    }) as T;
  return {
    ...fs,
    openSync: guard(fs.openSync),
    readFileSync: guard(fs.readFileSync as never),
    readdirSync: guard(fs.readdirSync as never),
  };
});
vi.mock("../src/scanners/sast.js", async () => {
  const native = await import("../src/scanners/native-sast.js");
  return { runAllSast: async (target: string) => [await native.runNativeSast(target)] };
});
vi.mock("../src/scanners/tools.js", () => ({ isToolAvailable: async () => false }));

const EVAL = "eval(user);\n";
const windows = process.platform === "win32";
let root: string;

function put(name: string, content = EVAL): string {
  const path = join(root, name);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content);
  return path;
}

function skipped(result: ScanResult): Record<string, string> {
  const files = result.metadata?.skipped_files ?? [];
  expect(result.metadata?.skipped_count ?? 0).toBe(files.length);
  return Object.fromEntries(files.map((f) => [f.path, f.reason]));
}

function canSymlink(): boolean {
  const dir = mkdtempSync(join(tmpdir(), "argus-link-"));
  try {
    symlinkSync(join(dir, "missing"), join(dir, "link"));
    return true;
  } catch {
    return false;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const symlinks = canSymlink();

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "argus-skipped-"));
});
afterEach(() => {
  denied.clear();
  vi.restoreAllMocks();
  rmSync(root, { recursive: true, force: true });
});

// Both scanners walk the tree themselves and must agree.
describe.each([
  ["argus-native", runNativeSast],
  ["argus-secrets", runPatternSecrets],
])("%s", (_name, scan: (target: string) => Promise<ScanResult>) => {
  it("adds nothing when no file was skipped", async () => {
    put("app.js");
    put("node_modules/a.js");
    expect(await scan(root)).not.toHaveProperty("metadata");
    expect(await scan(join(root, "missing"))).not.toHaveProperty("metadata");
  });

  it("lists an unreadable file and an unreadable folder", async () => {
    put("ok.js");
    put("locked.js");
    put("no_list/a.js");
    denied.add("locked.js").add("no_list");
    expect(skipped(await scan(root))).toEqual({ "locked.js": "unreadable", no_list: "unreadable" });
    expect(skipped(await scan(join(root, "locked.js")))).toEqual({ "locked.js": "unreadable" });
  });

  it("scans folders up to the depth limit and lists deeper ones", async () => {
    const levels = Array.from({ length: MAX_SCAN_DEPTH }, () => "d").join("/");
    const code = `eval(user); const api_key = "${"x".repeat(20)}";\n`;
    put(`${levels}/last.js`, code);
    put(`${levels}/d/deep.js`, code);
    const result = await scan(root);
    expect(new Set(result.findings.map((f) => basename(f.file ?? "")))).toEqual(new Set(["last.js"]));
    expect(skipped(result)).toEqual({ [`${levels}/d`]: "too-deep" });
  });

  it.skipIf(!symlinks)("lists symlinks to source files and folders", async () => {
    const outside = mkdtempSync(join(tmpdir(), "argus-outside-"));
    try {
      writeFileSync(join(outside, "secret.js"), EVAL);
      put("ok.js");
      symlinkSync(join(outside, "secret.js"), join(root, "link.js"));
      symlinkSync(outside, join(root, "folder"), "dir");
      symlinkSync(join(outside, "photo.png"), join(root, "photo.png")); // never scanned: not listed
      symlinkSync(outside, join(root, "node_modules"), "dir");
      const result = await scan(root);
      expect(result.metadata).toEqual({
        skipped_files: [{ path: "folder", reason: "symlink" }, { path: "link.js", reason: "symlink" }],
        skipped_count: 2,
        ignored_count: 1,
      });
      expect(skipped(await scan(join(root, "link.js")))).toEqual({ "link.js": "symlink" });
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it.skipIf(windows)("lists a FIFO instead of blocking on it", async () => {
    put("ok.js");
    execFileSync("mkfifo", [join(root, "pipe.js"), join(root, "pipe.png")]);
    expect(skipped(await scan(root))).toEqual({ "pipe.js": "not-a-regular-file" });
    expect(skipped(await scan(join(root, "pipe.js")))).toEqual({ "pipe.js": "not-a-regular-file" });
  });

  it.skipIf(windows || process.getuid?.() === 0)("handles real permissions", async () => {
    put("ok.js");
    chmodSync(put("locked.js"), 0);
    put("no_list/a.js");
    put("no_enter/a.js");
    chmodSync(join(root, "no_list"), 0);
    chmodSync(join(root, "no_enter"), 0o444);
    try {
      expect(skipped(await scan(root))).toEqual({
        "locked.js": "unreadable", no_list: "unreadable", "no_enter/a.js": "unreadable",
      });
    } finally {
      chmodSync(join(root, "no_list"), 0o755);
      chmodSync(join(root, "no_enter"), 0o755);
    }
  });
});

describe("argus-native", () => {
  it("lists an unreadable bin/ folder and an extensionless script", async () => {
    put("ok.js");
    put("bin/run.sh");
    put("deploy", "#!/bin/sh\n");
    denied.add("bin").add("deploy");
    expect(skipped(await runNativeSast(root))).toEqual({ bin: "unreadable", deploy: "unreadable" });
  });

  it("reports skipped files when nothing could be scanned", async () => {
    put("no_list/a.js");
    denied.add("no_list");
    const result = await runNativeSast(root);
    expect(result.errors).toEqual(["No source files found to scan"]);
    expect(skipped(result)).toEqual({ no_list: "unreadable" });
  });
});

describe("argus-pii data files", () => {
  const limit = 2 * 1024 * 1024;

  it.skipIf(windows)("lists a FIFO instead of blocking on it", async () => {
    execFileSync("mkfifo", [join(root, "data.csv")]);
    expect(skipped(await runPiiScan(root))).toEqual({ "data.csv": "not-a-regular-file" });
    expect(skipped(await runPiiScan(join(root, "data.csv")))).toEqual({ "data.csv": "not-a-regular-file" });
  });

  it("lists files over the size limit and unreadable ones", async () => {
    put("big.csv", "x".repeat(limit + 1));
    put("at_limit.csv", "x".repeat(limit));
    put("locked.csv", "x");
    denied.add("locked.csv");
    expect(skipped(await runPiiScan(root))).toEqual({ "big.csv": "too-large", "locked.csv": "unreadable" });
  });
});

describe("text and JSON output", () => {
  const note = "Skipped 1 path (not scanned by the built-in scanners): locked.js (unreadable)";

  async function report() {
    put("ok.js", "const x = 1;\n");
    put("locked.js");
    denied.add("locked.js");
    return buildReport(root, "sast", [await runNativeSast(root)]);
  }

  it("ends the table with one line, with and without findings", async () => {
    const clean = await report();
    expect(clean.summary.total).toBe(0);
    expect(formatTable(clean).endsWith(`No security findings.\n\n${note}`)).toBe(true);
    expect(formatRuleGroups(clean, []).endsWith(`\n\n${note}`)).toBe(true);
    put("bad.js");
    const found = buildReport(root, "sast", [await runNativeSast(root)]);
    expect(found.summary.total).toBeGreaterThan(0);
    expect(formatTable(found).endsWith(`\n\n${note}`)).toBe(true);
  });

  it("adds the line to the launch check and the fields to JSON, and doesn't fail the run", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const data = await report();
    expect(printScanReport(data, "table", "low", { writeCsv: false, vibe: true })).toBe(0);
    expect(String(log.mock.calls[0][0]).endsWith(note)).toBe(true);
    expect(printScanReport(data, "json", "low", { writeCsv: false })).toBe(0);
    const [result] = JSON.parse(String(log.mock.calls[1][0])).results;
    expect(result.metadata.skipped_files).toEqual([{ path: "locked.js", reason: "unreadable" }]);
    expect(result.metadata.skipped_count).toBe(1);
  });

  it("lists each path once, cuts after 10 and stays on one line", () => {
    const result = (log: SkipLog): ScanResult =>
      ({ tool: "t", scanType: "sast", target: ".", findings: [], errors: [], metadata: log.toMetadata() });
    expect(skippedLine([result(new SkipLog())])).toBeUndefined();
    const log = new SkipLog();
    log.add("a\n\u001b[31mb c.js", "symlink");
    expect(skippedLine([result(log), result(log)])).toBe(
      "Skipped 1 path (not scanned by the built-in scanners): a??[31mb c.js (symlink)",
    );
    for (let i = 0; i < 11; i++) log.add(`f${i}.js`, "not-a-regular-file");
    expect(skippedLine([result(log)])).toMatch(/^Skipped 12 paths .*not a regular file\), \+2 more$/);
  });
});

describe("review", () => {
  const git = (cwd: string, ...args: string[]) =>
    execa("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", ...args], { cwd });

  beforeEach(async () => {
    await git(root, "init", "-q");
    put("tracked.js", "const x = 1;\n");
    await git(root, "add", ".");
    await git(root, "commit", "-qm", "fixture");
  });

  it.skipIf(!symlinks)("lists changed symlinks, in the working tree and in the index", async () => {
    mkdirSync(join(root, "folder"));
    symlinkSync(join(dirname(root), "outside.js"), join(root, "dangling_out.js"));
    symlinkSync(tmpdir(), join(root, "out"), "dir");
    symlinkSync("tracked.js", join(root, "in.js"));
    symlinkSync("folder", join(root, "dir_link"), "dir");
    put("tracked.js", "const x = 2;\n");
    put("build/a.js");
    const working = await runReview(root);
    expect(working.files).toEqual(["tracked.js"]);
    expect(skipped(working.report.results[0])).toEqual({
      "dangling_out.js": "outside-root", out: "outside-root", "in.js": "symlink", dir_link: "symlink",
    });
    expect(working.report.results[0].metadata?.ignored_count).toBe(1);

    await git(root, "add", "in.js", "out");
    expect(skipped((await runReview(root, { staged: true })).report.results[0])).toEqual({
      out: "outside-root", "in.js": "symlink",
    });
  });

  it("lists a nested repository, as an untracked folder and as a submodule entry", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    put("nested/a.js");
    await git(join(root, "nested"), "init", "-q");
    await git(join(root, "nested"), "add", ".");
    await git(join(root, "nested"), "commit", "-qm", "nested");
    expect(await runReviewCli([root, "--no-csv", "--fail-on", "low"])).toBe(0);
    expect(String(log.mock.calls[0][0])).toContain("): nested (not a regular file)");
    expect(error).toHaveBeenCalledWith("None of the changed files could be reviewed.");

    await git(root, "add", "nested");
    const { report } = await runReview(root, { staged: true });
    expect(skipped(report.results[0])).toEqual({ nested: "not-a-regular-file" });
  });

  it("does not list deleted files", async () => {
    put("new.js");
    await git(root, "add", "new.js");
    rmSync(join(root, "new.js"));
    expect((await runReview(root)).report.results).toEqual([]);
  });
});

const PYTHON_SKIPPED = new URL("../../languages/src/argus_languages/skipped.py", import.meta.url);

it.skipIf(!existsSync(PYTHON_SKIPPED))("uses the same reasons and depth limit as argus-languages", () => {
  const source = readFileSync(PYTHON_SKIPPED, "utf8");
  expect(Number(/^MAX_SCAN_DEPTH = (\d+)$/m.exec(source)?.[1])).toBe(MAX_SCAN_DEPTH);
  const values = new Map([...source.matchAll(/^([A-Z_]+) = "([\w-]+)"$/gm)].map((m) => [m[1], m[2]]));
  const names = /^SKIP_REASONS = \(([^)]*)\)/m.exec(source)?.[1].match(/[A-Z_]+/g) ?? [];
  expect(names.map((name) => values.get(name))).toEqual([...SKIP_REASONS]);
});
