import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import type { Finding, ScanReport, ScanResult, Severity } from "./types.js";
import { countsTowardFailure } from "./noise.js";
import { applyPolicy, loadPolicy } from "./policy.js";
import { skippedLine } from "./skipped.js";
import { formatVibeReport, vibeSummary } from "./vibe.js";

function countBySeverity(results: ScanResult[]) {
  const counts = { critical: 0, high: 0, moderate: 0, low: 0, info: 0, total: 0 };
  for (const r of results) {
    for (const f of r.findings) {
      counts[f.severity]++;
      counts.total++;
    }
  }
  return counts;
}

export function buildReport(
  target: string,
  scanType: string,
  results: ScanResult[],
): ScanReport {
  const summary = countBySeverity(results);
  return { target, scanType, results, summary };
}

const LOCATION_WIDTH = 26;

/** `text` with the skipped-files line at the end, unchanged when nothing was skipped. */
function withSkippedLine(text: string, report: ScanReport): string {
  const line = skippedLine(report.results);
  return line ? `${text}\n\n${line}` : text;
}

/** Keep the end of long paths (file name and line), not the start. */
export function fitLocation(location: string, width = LOCATION_WIDTH): string {
  const text = location.length > width ? `\u2026${location.slice(-(width - 1))}` : location;
  return text.padEnd(width);
}

export function formatTable(report: ScanReport): string {
  const lines: string[] = [];
  lines.push(`Argus ${report.scanType.toUpperCase()} scan — ${report.target}`);
  lines.push(`Total findings: ${report.summary.total}`);
  lines.push(
    `  critical: ${report.summary.critical}  high: ${report.summary.high}  ` +
      `moderate: ${report.summary.moderate}  low: ${report.summary.low}`,
  );
  lines.push("");

  for (const result of report.results) {
    const notes = [...result.errors, ...(result.notes ?? [])];
    if (notes.length > 0) {
      lines.push(`[${result.tool}] notes:`);
      for (const err of notes) {
        for (const line of err.split("\n")) {
          lines.push(`  ${line}`);
        }
      }
      lines.push("");
    }
  }

  if (report.notes?.length) {
    lines.push("[policy] notes:");
    for (const note of report.notes) lines.push(`  ${note}`);
    lines.push("");
  }

  if (report.summary.total === 0) {
    lines.push("No security findings.");
    return withSkippedLine(lines.join("\n"), report);
  }

  lines.push("SEVERITY  LOCATION                   FINDING");
  lines.push("-".repeat(78));

  for (const result of report.results) {
    for (const f of result.findings) {
      const sev = f.severity.toUpperCase().padEnd(8);
      const loc = fitLocation(
        f.package
          ? `${f.package}${f.version ? `@${f.version.split(", ").pop()}` : ""}`
          : f.file
            ? `${f.file}${f.line ? `:${f.line}` : ""}`
            : f.tool,
      );
      lines.push(`${sev} ${loc} ${f.title.slice(0, 42)}`);
      if (f.ruleId) {
        const tags = [
          f.confidence === "low" ? "low confidence" : "",
          f.context === "dev-dependency" ? "dev dependency" : f.context ? `in ${f.context}` : "",
        ].filter(Boolean);
        lines.push(`         [${f.tool}] ${f.ruleId}${tags.length ? ` (${tags.join(", ")})` : ""}`);
      }
      if (f.acceptedRisk) {
        const why = f.acceptedRisk.reason ? `: ${f.acceptedRisk.reason}` : "";
        lines.push(`         accepted risk until ${f.acceptedRisk.expires}${why} (does not fail the gate)`);
      } else if (f.acceptedRiskExpired) {
        lines.push(`         accepted risk EXPIRED on ${f.acceptedRiskExpired}: counts again`);
      }
      if (f.paths?.some((p) => p.includes(" \u203a "))) {
        const more = f.paths.length > 3 ? ` (+${f.paths.length - 3} more)` : "";
        lines.push(`         via ${f.paths.slice(0, 3).join(", ")}${more}`);
      }
      if (f.package && f.file && f.file.includes("/")) lines.push(`         lockfile: ${f.file}`);
      if (f.fix) lines.push(`         fix: ${f.fix}`);
      if (f.url) lines.push(`         ${f.url}`);
      if (f.description) lines.push(`         ${f.description}`);
    }
  }

  return withSkippedLine(lines.join("\n"), report);
}

const SEVERITY_ORDER: Severity[] = ["critical", "high", "moderate", "low", "info"];

export interface RuleGroup {
  severity: Severity;
  ruleId: string;
  title: string;
  count: number;
  files: string[];
  moreFiles: number;
  fix: string;
}

const TOP_FILES = 3;

/** `--group-by rule` (#385): one entry per rule, most severe first, then most findings. */
export function groupFindingsByRule(report: ScanReport): RuleGroup[] {
  const groups = new Map<string, RuleGroup>();
  const files = new Map<string, Map<string, number>>();
  for (const result of report.results) {
    for (const f of result.findings) {
      // Findings without a rule id (npm audit, some secret scanners) group by tool and title.
      const key = f.ruleId || `${f.tool || result.tool}: ${f.title}`;
      let group = groups.get(key);
      if (!group) {
        group = { severity: f.severity, ruleId: key, title: f.title, count: 0, files: [], moreFiles: 0, fix: "" };
        groups.set(key, group);
      }
      group.count++;
      if (SEVERITY_ORDER.indexOf(f.severity) < SEVERITY_ORDER.indexOf(group.severity)) group.severity = f.severity;
      if (!group.fix && f.fix) group.fix = f.fix.split("\n")[0].trim();
      const location = f.file || f.package;
      if (location) {
        const counts = files.get(key) ?? new Map<string, number>();
        counts.set(location, (counts.get(location) ?? 0) + 1);
        files.set(key, counts);
      }
    }
  }
  for (const [key, group] of groups) {
    const ranked = [...(files.get(key) ?? new Map<string, number>())].sort(
      (a, b) => b[1] - a[1] || a[0].localeCompare(b[0]),
    );
    group.files = ranked.slice(0, TOP_FILES).map(([name]) => name);
    group.moreFiles = Math.max(ranked.length - TOP_FILES, 0);
  }
  return [...groups.values()].sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
      b.count - a.count ||
      a.ruleId.localeCompare(b.ruleId),
  );
}

export function formatRuleGroups(report: ScanReport, groups: RuleGroup[]): string {
  const lines: string[] = [];
  lines.push(`Argus ${report.scanType.toUpperCase()} scan — ${report.target}`);
  lines.push(`Total findings: ${report.summary.total} from ${groups.length} rule(s)`);
  lines.push("");
  if (groups.length === 0) {
    lines.push("No security findings.");
    return withSkippedLine(lines.join("\n"), report);
  }
  const ruleWidth = Math.min(Math.max(...groups.map((g) => g.ruleId.length), 4), 40);
  const filesCell = (g: RuleGroup) => g.files.join(", ") + (g.moreFiles ? ` +${g.moreFiles} more` : "");
  const filesWidth = Math.max(...groups.map((g) => filesCell(g).length), "TOP FILES".length);
  lines.push(`SEVERITY  ${"RULE".padEnd(ruleWidth)}  COUNT  ${"TOP FILES".padEnd(filesWidth)}  FIX`);
  for (const g of groups) {
    const rule = g.ruleId.length > ruleWidth ? `${g.ruleId.slice(0, ruleWidth - 1)}…` : g.ruleId;
    lines.push(
      `${g.severity.toUpperCase().padEnd(8)}  ${rule.padEnd(ruleWidth)}  ${String(g.count).padStart(5)}  ${filesCell(g).padEnd(filesWidth)}  ${g.fix}`.trimEnd(),
    );
  }
  return withSkippedLine(lines.join("\n"), report);
}

/** Findings at or above failOn; low-confidence ones only when includeLowConfidence. */
export function countFailing(
  report: ScanReport,
  failOn: Severity,
  includeLowConfidence = false,
): number {
  const threshold = SEVERITY_ORDER.indexOf(failOn);
  if (threshold < 0) return 0;
  let count = 0;
  for (const result of report.results) {
    for (const f of result.findings) {
      const rank = SEVERITY_ORDER.indexOf(f.severity);
      if (rank >= 0 && rank <= threshold && countsTowardFailure(f, includeLowConfidence)) count++;
    }
  }
  return count;
}

export function shouldFail(
  report: ScanReport,
  failOn: Severity,
  includeLowConfidence = false,
): boolean {
  return countFailing(report, failOn, includeLowConfidence) > 0;
}

function csvCell(value: string | number | undefined): string {
  const text = value === undefined ? "" : String(value);
  if (/[",\n\r]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

export function formatCsv(report: ScanReport): string {
  const headers = [
    "severity",
    "scan_type",
    "tool",
    "file",
    "line",
    "rule_id",
    "title",
    "description",
    "package",
    "version",
    "url",
    "confidence",
    "context",
    "via",
    "fix",
  ];
  const rows = [headers.join(",")];

  for (const result of report.results) {
    for (const f of result.findings) {
      rows.push(
        [
          csvCell(f.severity),
          csvCell(result.scanType),
          csvCell(f.tool),
          csvCell(f.file),
          csvCell(f.line),
          csvCell(f.ruleId),
          csvCell(f.title),
          csvCell(f.description),
          csvCell(f.package),
          csvCell(f.version),
          csvCell(f.url),
          csvCell(f.confidence),
          csvCell(f.context),
          csvCell(f.paths?.join("; ")),
          csvCell(f.fix),
        ].join(","),
      );
    }
  }

  return rows.join("\n") + "\n";
}

// XML 1.0 forbids C0 control characters other than tab, LF, and CR.
const INVALID_XML_CHARS_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g;

function sanitizeXml(value: string): string {
  return value.replace(INVALID_XML_CHARS_RE, "");
}

function escapeXmlText(value: string): string {
  return sanitizeXml(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function escapeXmlAttr(value: string): string {
  return escapeXmlText(value).replace(/"/g, "&quot;").replace(/'/g, "&apos;");
}

function isBelowFailOn(severity: Severity, failOn: Severity | "never"): boolean {
  if (failOn === "never") return false;
  const threshold = SEVERITY_ORDER.indexOf(failOn);
  if (threshold === -1) return false;
  const rank = SEVERITY_ORDER.indexOf(severity);
  return rank === -1 || rank > threshold;
}

function skipReason(
  finding: Finding,
  failOn: Severity | "never",
  includeLowConfidence: boolean,
): string | null {
  if (isBelowFailOn(finding.severity, failOn)) {
    return `Severity '${finding.severity}' is below fail-on threshold '${failOn}'`;
  }
  if (failOn !== "never" && !countsTowardFailure(finding, includeLowConfidence)) {
    return finding.acceptedRisk
      ? "Covered by an accepted risk policy"
      : "Low-confidence finding excluded from fail-on threshold";
  }
  return null;
}

export function formatJunit(
  report: ScanReport,
  failOn: Severity | "never" = "never",
  includeLowConfidence = false,
): string {
  const grouped = new Map<string, Finding[]>();
  for (const result of report.results) {
    const tool = result.tool || "argus";
    let list = grouped.get(tool);
    if (!list) {
      list = [];
      grouped.set(tool, list);
    }
    list.push(...result.findings);
  }

  let totalTests = 0;
  let totalFailures = 0;
  let totalSkipped = 0;
  const defaultTarget = report.target || ".";
  const suiteBlocks: string[] = [];

  for (const [tool, findings] of grouped.entries()) {
    let suiteFailures = 0;
    let suiteSkipped = 0;
    const caseBlocks: string[] = [];

    for (const finding of findings) {
      const ruleId = finding.ruleId || finding.title || "finding";
      const filePath = finding.file || defaultTarget;
      const line = finding.line ?? 0;
      const caseName = `${ruleId} ${filePath}:${line}`;

      const skipMsg = skipReason(finding, failOn, includeLowConfidence);
      if (skipMsg !== null) {
        caseBlocks.push(
          `    <testcase name="${escapeXmlAttr(caseName)}" classname="${escapeXmlAttr(tool)}">\n` +
            `      <skipped message="${escapeXmlAttr(skipMsg)}" />\n` +
            `    </testcase>`,
        );
        suiteSkipped++;
      } else {
        const guidance = finding.fix || finding.description || finding.title || "";
        caseBlocks.push(
          `    <testcase name="${escapeXmlAttr(caseName)}" classname="${escapeXmlAttr(tool)}">\n` +
            `      <failure message="${escapeXmlAttr(finding.title || "Security finding")}" type="${escapeXmlAttr(finding.severity)}">${escapeXmlText(guidance)}</failure>\n` +
            `    </testcase>`,
        );
        suiteFailures++;
      }
    }

    const suiteTests = findings.length;
    totalTests += suiteTests;
    totalFailures += suiteFailures;
    totalSkipped += suiteSkipped;

    if (caseBlocks.length === 0) {
      suiteBlocks.push(
        `  <testsuite name="${escapeXmlAttr(tool)}" tests="0" failures="0" skipped="0" />`,
      );
    } else {
      suiteBlocks.push(
        `  <testsuite name="${escapeXmlAttr(tool)}" tests="${suiteTests}" failures="${suiteFailures}" skipped="${suiteSkipped}">\n` +
          `${caseBlocks.join("\n")}\n` +
          `  </testsuite>`,
      );
    }
  }

  const header = `<?xml version="1.0" encoding="utf-8"?>\n`;
  if (suiteBlocks.length === 0) {
    return `${header}<testsuites tests="0" failures="0" skipped="0" />`;
  }
  return (
    `${header}<testsuites tests="${totalTests}" failures="${totalFailures}" skipped="${totalSkipped}">\n` +
    `${suiteBlocks.join("\n")}\n` +
    `</testsuites>`
  );
}

export function defaultCsvPath(report: ScanReport): string {
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
  return join(process.cwd(), `argus-${report.scanType}-${stamp}.csv`);
}

export function writeScanCsv(report: ScanReport, outputPath: string): void {
  mkdirSync(dirname(outputPath), { recursive: true });
  writeFileSync(outputPath, formatCsv(report), "utf8");
}

export function printScanReport(
  report: ScanReport,
  format: "json" | "table" | "csv" | "junit",
  failOn: Severity | "never",
  options: {
    csvPath?: string;
    writeCsv?: boolean;
    includeLowConfidence?: boolean;
    policyPath?: string;
    /** `scan vibe`: score, verdict and fix prompts instead of the findings table. */
    vibe?: boolean;
    /** One row per rule instead of one per finding (table and JSON). */
    groupBy?: "rule";
  } = {},
): number {
  applyPolicy(report, loadPolicy(report.target, options.policyPath));
  report.summary = countBySeverity(report.results); // suppressions may have removed findings
  for (const note of report.notes ?? []) console.error(`Policy: ${note}`);
  const writeCsv = options.writeCsv !== false;
  const csvPath = options.csvPath ?? defaultCsvPath(report);

  if (writeCsv) {
    writeScanCsv(report, csvPath);
    console.error(`CSV report written: ${csvPath}`);
  }

  if (options.vibe && format !== "csv" && format !== "junit") {
    const summary = vibeSummary(report.results, report.target);
    console.log(
      format === "json"
        ? JSON.stringify({ ...report, vibe: summary }, null, 2)
        : withSkippedLine(formatVibeReport(summary, report.target), report),
    );
  } else if (options.groupBy === "rule" && format === "json") {
    console.log(JSON.stringify({ ...report, ruleGroups: groupFindingsByRule(report) }, null, 2));
  } else if (options.groupBy === "rule" && format === "table") {
    console.log(formatRuleGroups(report, groupFindingsByRule(report)));
  } else if (format === "json") {
    console.log(JSON.stringify(report, null, 2));
  } else if (format === "csv") {
    console.log(formatCsv(report));
  } else if (format === "junit") {
    console.log(formatJunit(report, failOn, options.includeLowConfidence === true));
  } else {
    console.log(formatTable(report));
  }

  const includeLow = options.includeLowConfidence === true;
  if (failOn !== "never" && !includeLow) {
    const skipped = countFailing(report, failOn, true) - countFailing(report, failOn);
    if (skipped > 0) {
      console.error(
        `Note: ${skipped} low-confidence finding(s) at or above '${failOn}' are shown but do ` +
          "not fail the run. Add --fail-on-low-confidence to count them.",
      );
    }
  }
  if (failOn !== "never" && shouldFail(report, failOn, includeLow)) {
    console.error(`Failed: findings at or above '${failOn}' severity`);
    return 1;
  }

  return 0;
}
