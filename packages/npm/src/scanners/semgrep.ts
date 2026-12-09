import { lstatSync } from "node:fs";
import { dirname, isAbsolute, relative, sep } from "node:path";
import { execa } from "execa";
import { ensureOpengrepBinary, opengrepCachePath } from "./opengrep-installer.js";
import { networkDisabled } from "./osv-deps.js";
import { mapSemgrepSeverity } from "./severity.js";
import { isToolAvailable } from "./tools.js";
import type { Finding, ScanResult } from "./types.js";

interface SemgrepResult {
  check_id?: string;
  path?: string;
  start?: { line?: number };
  extra?: {
    message?: string;
    severity?: string;
    lines?: string;
    metadata?: { cwe?: string[]; owasp?: string[] };
  };
}

// Bracket keys that cannot come from a request: UPPER_CASE constants, string and number literals.
const CONSTANT_KEY = /^\s*(?:[A-Z][A-Z0-9_]*(?:\.[A-Z][A-Z0-9_]*)*|'[^']*'|"[^"]*"|\d+)\s*$/;

/**
 * Opengrep's remote-property-injection fires on any obj[key] = value in an Express handler, even
 * when the key is a constant (headers[REQUEST_ID_HEADER] = id). Those are kept, at low confidence.
 */
export function hasOnlyConstantKeys(ruleId: string, lines: string | undefined): boolean {
  if (!ruleId.endsWith("remote-property-injection") || !lines) return false;
  const keys = [...lines.matchAll(/\[([^\[\]]*)\]/g)].map((m) => m[1]);
  return keys.length > 0 && keys.every((key) => CONSTANT_KEY.test(key));
}

interface SemgrepOutput {
  results?: SemgrepResult[];
  errors?: Array<{ message?: string }>;
}

export interface ResolvedSastEngine {
  cmd: string;
  args: string[];
  tool: "semgrep" | "opengrep";
}

export async function resolveSemgrepCommand(): Promise<ResolvedSastEngine | null> {
  if (await isToolAvailable("semgrep")) {
    return { cmd: "semgrep", args: [], tool: "semgrep" };
  }

  if (await isToolAvailable("opengrep")) {
    return { cmd: "opengrep", args: [], tool: "opengrep" };
  }

  const cached = opengrepCachePath();
  if (cached) {
    const downloaded = await ensureOpengrepBinary();
    if (downloaded) {
      return { cmd: downloaded, args: [], tool: "opengrep" };
    }
  }

  if (await isToolAvailable("uvx")) {
    // --offline: with --no-network, use semgrep only if uv already has it cached.
    return { cmd: "uvx", args: networkDisabled() ? ["--offline", "semgrep"] : ["semgrep"], tool: "semgrep" };
  }

  if (await isToolAvailable("python3")) {
    return { cmd: "python3", args: ["-m", "semgrep"], tool: "semgrep" };
  }
  if (await isToolAvailable("python")) {
    return { cmd: "python", args: ["-m", "semgrep"], tool: "semgrep" };
  }

  return null;
}

/** Report paths relative to the scan root, like the other scanners (Opengrep prints absolute ones). */
function relativePath(file: string | undefined, root: string): string | undefined {
  if (!file || !isAbsolute(file)) return file;
  const rel = relative(root, file);
  return rel.startsWith("..") ? file : rel.split(sep).join("/");
}

/** First sentence of a rule message, so finding lists stay readable; the full text goes in the description. */
export function shortTitle(message: string | undefined, ruleId: string): string {
  const text = (message ?? "").replace(/\s+/g, " ").trim();
  if (!text) return ruleId;
  const sentence = text.match(/^.+?[.!?](?=\s|$)/)?.[0] ?? text;
  return sentence.length <= 120 ? sentence : `${sentence.slice(0, 117).trimEnd()}…`;
}

export function parseSemgrepJson(
  stdout: string,
  result: ScanResult,
  tool: string,
  root?: string,
): void {
  let data: SemgrepOutput = {};
  try {
    data = JSON.parse(stdout || "{}") as SemgrepOutput;
  } catch {
    result.errors.push("Failed to parse semgrep JSON output");
    return;
  }

  for (const err of data.errors ?? []) {
    if (err.message) result.errors.push(err.message);
  }

  for (const r of data.results ?? []) {
    const ruleId = r.check_id ?? "unknown";
    result.findings.push({
      title: shortTitle(r.extra?.message, ruleId),
      severity: mapSemgrepSeverity(r.extra?.severity),
      tool,
      file: root ? relativePath(r.path, root) : r.path,
      line: r.start?.line,
      ruleId,
      ...(hasOnlyConstantKeys(ruleId, r.extra?.lines) ? { confidence: "low" as const } : {}),
      description: [
        r.extra?.message ?? "",
        r.extra?.metadata?.cwe?.length ? `CWE: ${r.extra.metadata.cwe.join(", ")}` : "",
        r.extra?.metadata?.owasp?.length ? `OWASP: ${r.extra.metadata.owasp.join(", ")}` : "",
      ]
        .filter(Boolean)
        .join(" | "),
    });
  }
}

function scanRoot(target: string): string {
  try {
    return lstatSync(target).isDirectory() ? target : dirname(target);
  } catch {
    return target;
  }
}

export async function runSemgrepSast(target: string, timeoutMs = 300_000): Promise<ScanResult> {
  const result: ScanResult = {
    tool: "semgrep",
    scanType: "sast",
    target,
    findings: [],
    errors: [],
  };

  const resolved = await resolveSemgrepCommand();
  if (!resolved) {
    result.errors.push(
      "Deep SAST engine unavailable on this platform.\n" +
        "  Built-in argus-native + eslint-security still ran.\n" +
        "  Optional: pip install semgrep  OR  install opengrep from github.com/opengrep/opengrep",
    );
    return result;
  }

  result.tool = resolved.tool;

  const baseArgs = ["scan", "--config", "auto", "--json", "--quiet", target];
  const cmd = resolved.cmd;
  const args = [...resolved.args, ...baseArgs];

  try {
    const { stdout, stderr, exitCode } = await execa(cmd, args, {
      timeout: timeoutMs,
      reject: false,
    });

    parseSemgrepJson(stdout, result, resolved.tool, scanRoot(target));

    if (stderr && result.findings.length === 0 && result.errors.length === 0) {
      result.errors.push(stderr.slice(0, 400));
    }

    // Semgrep/Opengrep exit 1 when findings exist — that is OK
    if (exitCode !== 0 && exitCode !== 1 && result.findings.length === 0) {
      result.errors.push(`${resolved.tool} exited with code ${exitCode}`);
    }
  } catch (err) {
    result.errors.push(err instanceof Error ? err.message : String(err));
  }

  return result;
}
