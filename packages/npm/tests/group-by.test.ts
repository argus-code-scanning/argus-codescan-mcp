import { afterEach, describe, expect, it, vi } from "vitest";
import { buildReport, groupFindingsByRule, printScanReport } from "../src/scanners/report.js";
import type { Finding, Severity } from "../src/scanners/types.js";

function finding(ruleId: string, severity: Severity, file: string, fix?: string): Finding {
  return { title: `${ruleId} title`, tool: "argus-native", severity, file, line: 1, ruleId, fix };
}

function report() {
  return buildReport(".", "all", [{
    tool: "argus-native",
    scanType: "sast",
    target: ".",
    findings: [
      finding("sql-injection", "high", "src/db.ts", "Use parameterized queries."),
      finding("sql-injection", "high", "src/db.ts"),
      finding("sql-injection", "high", "src/api.ts"),
      finding("sql-injection", "high", "src/admin.ts"),
      finding("sql-injection", "high", "src/report.ts"),
      finding("hardcoded-secret", "critical", "config.ts", "Move it to an env var."),
      finding("weak-hash", "high", "src/auth.ts"),
      finding("debug-enabled", "low", "settings.ts"),
    ],
    errors: [],
  }]);
}

function output(fn: () => number): { code: number; out: string } {
  const lines: string[] = [];
  vi.spyOn(console, "log").mockImplementation((text: string) => { lines.push(text); });
  vi.spyOn(console, "error").mockImplementation(() => {});
  const code = fn();
  return { code, out: lines.join("\n") };
}

afterEach(() => vi.restoreAllMocks());

describe("--group-by rule", () => {
  it("sorts rules by severity, then count, with the top three files", () => {
    const groups = groupFindingsByRule(report());
    expect(groups.map((g) => g.ruleId)).toEqual(["hardcoded-secret", "sql-injection", "weak-hash", "debug-enabled"]);
    expect(groups[1]).toMatchObject({
      severity: "high",
      count: 5,
      files: ["src/db.ts", "src/admin.ts", "src/api.ts"],
      moreFiles: 1,
      fix: "Use parameterized queries.",
    });
  });

  it("prints one table row per rule", () => {
    const { out } = output(() => printScanReport(report(), "table", "never", { writeCsv: false, groupBy: "rule" }));
    expect(out).toMatch(/SEVERITY +RULE +COUNT +TOP FILES +FIX/);
    const row = out.split("\n").find((line) => line.includes("sql-injection")) ?? "";
    expect(row).toContain("src/db.ts, src/admin.ts, src/api.ts +1 more");
    expect(row.endsWith("Use parameterized queries.")).toBe(true);
    expect(out.indexOf("hardcoded-secret")).toBeLessThan(out.indexOf("sql-injection"));
    expect(out.indexOf("sql-injection")).toBeLessThan(out.indexOf("debug-enabled"));
  });

  it("adds ruleGroups to JSON and keeps the findings", () => {
    const { out } = output(() => printScanReport(report(), "json", "never", { writeCsv: false, groupBy: "rule" }));
    const parsed = JSON.parse(out);
    expect(parsed.ruleGroups).toHaveLength(4);
    expect(parsed.results[0].findings).toHaveLength(8);
  });

  it("leaves the rest of the JSON report byte for byte the same", () => {
    const plain = output(() => printScanReport(report(), "json", "never", { writeCsv: false })).out;
    vi.restoreAllMocks();
    const grouped = JSON.parse(
      output(() => printScanReport(report(), "json", "never", { writeCsv: false, groupBy: "rule" })).out,
    );
    expect(Object.keys(grouped).at(-1)).toBe("ruleGroups");
    delete grouped.ruleGroups;
    expect(JSON.stringify(grouped, null, 2)).toBe(plain);
  });

  it.each([
    { failOn: "critical" as const, expected: 1 },
    { failOn: "never" as const, expected: 0 },
  ])("keeps --fail-on $failOn", ({ failOn, expected }) => {
    const { code } = output(() => printScanReport(report(), "table", failOn, { writeCsv: false, groupBy: "rule" }));
    expect(code).toBe(expected);
  });
});
