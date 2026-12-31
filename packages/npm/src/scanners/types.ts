import type { SkipMetadata } from "./skipped.js";

export type Severity = "critical" | "high" | "moderate" | "low" | "info";

export interface Finding {
  title: string;
  severity: Severity;
  tool: string;
  file?: string;
  line?: number;
  package?: string;
  version?: string;
  description?: string;
  url?: string;
  ruleId?: string;
  /** Built-in rules: how likely a match is a real issue. Low does not fail --fail-on by default. */
  confidence?: Confidence;
  /** SCA: how the vulnerable package is installed, from a direct dependency down ("typeorm › tinyglobby › picomatch"). */
  paths?: string[];
  /** SCA: what to do about it. */
  fix?: string;
  /** Set when the code probably does not ship (tests, docs, bundles, dev-only dependencies); the severity was lowered one level. */
  context?: FindingContext;
  /** Covered by an unexpired .argus.yml accepted risk: shown, but never fails --fail-on. */
  acceptedRisk?: { id: string; reason: string; expires: string };
  /** The accepted risk that covered this finding expired on this date. */
  acceptedRiskExpired?: string;
}

export type Confidence = "high" | "medium" | "low";
export type FindingContext = "test" | "docs" | "generated" | "dev-dependency";

export interface ScanResult {
  tool: string;
  scanType: string;
  target: string;
  findings: Finding[];
  errors: string[];
  /** Informational messages printed with the results (not failures). */
  notes?: string[];
  /** Project directories that were scanned successfully (SCA: one per lockfile). */
  projects?: string[];
  /** Findings silenced by argus-ignore comments (with their reasons). */
  suppressed?: { ruleId: string; file: string; line: number; reason: string }[];
  /** Files the scan was expected to read but did not. Only set when there are any. */
  metadata?: SkipMetadata;
}

export interface ScanReport {
  target: string;
  scanType: string;
  results: ScanResult[];
  /** Policy notes (.argus.yml accepted risks that expired, expire soon or matched nothing). */
  notes?: string[];
  summary: {
    total: number;
    critical: number;
    high: number;
    moderate: number;
    low: number;
    info: number;
  };
}
