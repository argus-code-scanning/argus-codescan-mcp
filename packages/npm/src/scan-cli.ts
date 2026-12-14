import { resolve } from "node:path";
import { buildReport, printScanReport } from "./scanners/report.js";
import { runAllSast } from "./scanners/sast.js";
import { parseFailOn } from "./scanners/severity.js";
import { runOsvDependencyCheck } from "./scanners/osv-deps.js";
import { runNpmAuditSca } from "./scanners/sca.js";
import { runTerraformDependencyCheck } from "./scanners/terraform-deps.js";
import { runAllSecrets } from "./scanners/secrets.js";
import { runPiiScan, runPrivacyScan } from "./scanners/privacy.js";
import { runToolsCommand } from "./scanners/tools.js";
import { runVibeScan } from "./scanners/vibe.js";
import type { Severity } from "./scanners/types.js";
import { maybeShowFeedbackHint } from "./feedback-hint.js";

const SCAN_TYPES = new Set(["sca", "sast", "secrets", "pii", "privacy", "vibe", "all"]);

function printScanHelp(): void {
  console.log(`
argus-codescan scan — Windows, macOS, Linux (no brew, no Python)

USAGE:
  argus-codescan scan sca [path]       npm dependencies
  argus-codescan scan sast [path]      Source code (built-in scanners)
  argus-codescan scan secrets [path]   Credentials / API keys
  argus-codescan scan all [path]       Everything
  argus-codescan scan vibe [path]      Launch check for apps built with AI tools (Cursor, Lovable, Bolt, v0):
                                       Supabase RLS, Firebase rules, exposed keys, unprotected routes.
                                       Safety score, plain fixes and a prompt per finding to paste into your AI tool
  argus-codescan scan pii [path]       Personal data hardcoded in code, config and fixtures (opt-in)
  argus-codescan scan privacy [path]   GDPR/CCPA code patterns: trackers, consent, deletion, retention (opt-in)
  argus-codescan tools                 What's bundled

BUILT-IN (ships with npm install):
  argus-native     JS, TS, Python, Java/Kotlin + Spring config, PHP, Go — injection, XSS, SQLi, …
  eslint-security  JavaScript / JSX security rules
  argus-secrets    Pattern-based secret detection

OPTIONS:
  --format json|table|csv|junit  Console output (default: table)
  --output, -o FILE           CSV file path (default: argus-<type>-<timestamp>.csv in cwd)
  --no-csv                    Skip writing CSV file
  --fail-on critical|high|medium|low|never   (moderate = medium)
  --group-by rule             One row per rule: severity, count, top files, fix (table and json)
  --fail-on-low-confidence    Let low-confidence rule matches trigger --fail-on too
  --policy <file>             .argus.yml to use (default: found by walking up from the target)
  --no-network                No network: skip the OSV lookup and the Opengrep download (also ARGUS_NO_NETWORK=1)

FALSE POSITIVES:
  Add  // argus-ignore[rule-id]: reason  on the line (or the line above) to silence
  one finding. Findings in tests/, fixtures/, docs/, examples/ and *.min.js are
  lowered one severity level.

EXAMPLES:
  argus-codescan scan all .
  argus-codescan scan sast . --fail-on high
  argus-codescan scan sca . --output ./reports/deps.csv
`);
}

function parseScanArgs(args: string[]): {
  format: "json" | "table" | "csv" | "junit";
  failOn: Severity | "never";
  target: string;
  csvPath?: string;
  writeCsv: boolean;
  includeLowConfidence: boolean;
  policyPath?: string;
  groupBy?: "rule";
} {
  let format: "json" | "table" | "csv" | "junit" = "table";
  let failOn: Severity | "never" = "never";
  let csvPath: string | undefined;
  let writeCsv = true;
  let includeLowConfidence = false;
  let policyPath: string | undefined;
  let groupBy: "rule" | undefined;
  const positional: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--format" && args[i + 1]) {
      format = args[++i] as "json" | "table" | "csv" | "junit";
    } else if ((arg === "--output" || arg === "-o") && args[i + 1]) {
      csvPath = resolve(args[++i]);
    } else if (arg === "--no-csv") {
      writeCsv = false;
    } else if (arg === "--policy" && args[i + 1]) {
      policyPath = resolve(args[++i]);
    } else if (arg === "--no-network") {
      process.env.ARGUS_NO_NETWORK = "1";
    } else if (arg === "--fail-on-low-confidence") {
      includeLowConfidence = true;
    } else if (arg === "--group-by" && args[i + 1]) {
      const value = args[++i];
      if (value !== "rule") throw new Error(`Invalid --group-by value: ${value} (expected: rule)`);
      groupBy = value;
    } else if (arg === "--fail-on" && args[i + 1]) {
      failOn = parseFailOn(args[++i]);
    } else if (!arg.startsWith("-")) {
      positional.push(arg);
    }
  }

  return {
    format,
    failOn,
    target: resolve(positional[0] ?? "."),
    csvPath,
    writeCsv,
    includeLowConfidence,
    policyPath,
    groupBy,
  };
}

export async function runScanCli(args: string[]): Promise<number> {
  if (args.length === 0 || args[0] === "--help" || args[0] === "-h") {
    printScanHelp();
    return 0;
  }

  if (args[0] === "tools") {
    return runToolsCommand();
  }

  const scanType = args[0];
  let parsed: ReturnType<typeof parseScanArgs>;
  try {
    parsed = parseScanArgs(args.slice(1));
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    return 2;
  }
  const { format, failOn, target, csvPath, writeCsv, includeLowConfidence, policyPath, groupBy } = parsed;
  const reportOpts = { csvPath, writeCsv, includeLowConfidence, policyPath, groupBy };
  const code = await runScanType(scanType, target, format, failOn, reportOpts);
  if (SCAN_TYPES.has(scanType)) maybeShowFeedbackHint(format);
  return code;
}

async function runScanType(
  scanType: string,
  target: string,
  format: ReturnType<typeof parseScanArgs>["format"],
  failOn: ReturnType<typeof parseScanArgs>["failOn"],
  reportOpts: NonNullable<Parameters<typeof printScanReport>[3]>,
): Promise<number> {

  if (scanType === "sca") {
    console.error(`Running SCA scan (npm audit + OSV for every other lockfile + Terraform pinning) on: ${target}`);
    const [scaResult, osv, terraform] = await Promise.all([
      runNpmAuditSca(target),
      runOsvDependencyCheck(target),
      runTerraformDependencyCheck(target),
    ]);
    // Fatal only when nothing could be checked; skipped packages without a
    // lockfile are listed as notes in the report.
    const extra = [osv, terraform].filter((r) => r.projects?.length);
    const checked = scaResult.projects?.length || extra.length;
    if (scaResult.findings.length === 0 && extra.every((r) => r.findings.length === 0) && !checked) {
      for (const err of scaResult.errors) console.error(`Error: ${err}`);
      return 1;
    }
    if (!scaResult.projects?.length) scaResult.errors = [];
    const results = [scaResult, ...extra];
    return printScanReport(buildReport(target, "sca", results), format, failOn, reportOpts);
  }

  if (scanType === "sast") {
    console.error(`Running SAST scan (source code) on: ${target}`);
    console.error("  Built-in: argus-native + eslint-security + opengrep (auto, no pip)\n");
    const results = await runAllSast(target);
    return printScanReport(buildReport(target, "sast", results), format, failOn, reportOpts);
  }

  if (scanType === "secrets") {
    console.error(`Running secrets scan on: ${target}`);
    const results = await runAllSecrets(target);
    return printScanReport(buildReport(target, "secrets", results), format, failOn, reportOpts);
  }

  if (scanType === "pii") {
    console.error(`Running PII scan on: ${target}`);
    const result = await runPiiScan(target);
    return printScanReport(buildReport(target, "pii", [result]), format, failOn, reportOpts);
  }

  if (scanType === "privacy") {
    console.error(`Running privacy scan on: ${target} (code patterns, not a legal assessment)`);
    const result = await runPrivacyScan(target);
    return printScanReport(buildReport(target, "privacy", [result]), format, failOn, reportOpts);
  }

  if (scanType === "vibe") {
    console.error(`Running launch check on: ${target}`);
    const results = await runVibeScan(target);
    // A CSV only when asked for: --output FILE.
    const vibeOpts = { ...reportOpts, writeCsv: reportOpts.writeCsv && reportOpts.csvPath !== undefined, vibe: true };
    return printScanReport(buildReport(target, "vibe", results), format, failOn, vibeOpts);
  }

  if (scanType === "all") {
    console.error(`Running full scan on: ${target}`);
    console.error("  sca + sast (built-in) + secrets\n");
    const [sca, osv, terraform, sastResults, secretResults] = await Promise.all([
      runNpmAuditSca(target),
      runOsvDependencyCheck(target),
      runTerraformDependencyCheck(target),
      runAllSast(target),
      runAllSecrets(target),
    ]);
    const deps = [osv, terraform].filter((r) => r.projects?.length);
    const results = [sca, ...deps, ...sastResults, ...secretResults];
    return printScanReport(buildReport(target, "all", results), format, failOn, reportOpts);
  }

  console.error(`Unknown scan type: ${scanType}`);
  printScanHelp();
  return 1;
}

export { runToolsCommand };
