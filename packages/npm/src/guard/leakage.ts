/**
 * Sensitive-data detection and redaction for AI responses, logs and user input.
 *
 * `scanDataLeakage.detect(text)` reports what leaked and where; `scanDataLeakage.redact(text)`
 * also returns the text with each value replaced by `[REDACTED_<TYPE>]`. Raw values are never
 * put in a finding, only a masked preview. Mirrors `argus.guard.leakage` in the Python package.
 */

import { checkStrictness, luhnValid, shannonEntropy, type Strictness } from "./common.js";

export interface LeakFinding {
  type: string;
  start: number;
  end: number;
  line: number;
  column: number;
  preview: string;
}

export interface LeakScanResult {
  leaked: boolean;
  types: string[];
  findings: LeakFinding[];
  /** Only set by `redact`. */
  redacted?: string;
}

export interface LeakOptions {
  strictness?: Strictness;
  /** Check only these types (see LEAK_TYPES). Overrides the strictness selection. */
  types?: string[];
  /** Flag text that repeats 8+ consecutive words of this system prompt. */
  systemPrompt?: string;
  /** Exact strings (planted tokens) that must never appear. */
  canaries?: string[];
}

interface Detector {
  type: string;
  pattern: RegExp;
  group?: number;
  check?: (value: string) => boolean;
  levels?: Strictness[];
}

const MEDIUM_UP: Strictness[] = ["medium", "high"];

function cardOk(value: string): boolean {
  const digits = value.replace(/[ -]/g, "");
  return digits.length >= 13 && digits.length <= 19 && luhnValid(digits) && new Set(digits).size > 1;
}

function ssnOk(value: string): boolean {
  const [area, group, serial] = value.split("-");
  return area !== "000" && area !== "666" && !area.startsWith("9") && group !== "00" && serial !== "0000";
}

function secretOk(value: string): boolean {
  const lowered = value.toLowerCase();
  if (["true", "false", "null", "none", "undefined", "password", "changeme"].includes(lowered)) return false;
  if (/^(x+|\*+|\.+|<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|your[_-].*|example.*)$/.test(lowered)) return false;
  // A reference to where the secret lives, not the secret: os.environ[...], getenv(...), MY_API_KEY.
  if (/[[(]/.test(value) || /^[A-Z][A-Z0-9_]+$/.test(value)) return false;
  if (/^(os|process|env|config|settings|self|this|secrets|vault)\./.test(value)) return false;
  return shannonEntropy(value) >= 2.5;
}

function tokenOk(value: string): boolean {
  const mixed = /[A-Za-z]/.test(value) && /\d/.test(value);
  return mixed && shannonEntropy(value) >= 4.0 && !/^[0-9a-f]+$/.test(value);
}

/** Most specific first: where matches overlap, the earlier detector wins. */
const DETECTORS: Detector[] = [
  {
    type: "PRIVATE_KEY",
    pattern: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/g,
  },
  { type: "ANTHROPIC_KEY", pattern: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{20,}/g },
  { type: "OPENAI_KEY", pattern: /\bsk-(?:proj-|svcacct-|admin-|None-)?[A-Za-z0-9_-]{20,}(?<![-_])/g },
  { type: "AWS_ACCESS_KEY", pattern: /\b(?:AKIA|ASIA|ABIA|ACCA|AIDA|AROA)[0-9A-Z]{16}\b/g },
  {
    type: "AWS_SECRET_KEY",
    pattern: /\baws.{0,20}?(?:secret|private)[\w.-]{0,20}["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi,
    group: 1,
  },
  { type: "GITHUB_TOKEN", pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b/g },
  { type: "STRIPE_KEY", pattern: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { type: "GOOGLE_API_KEY", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { type: "SLACK_TOKEN", pattern: /\bxox[abposr]-[A-Za-z0-9-]{10,}/g },
  { type: "JWT", pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g },
  {
    // argus-ignore[db-connection-string]: detector label, not a connection string
    type: "DB_CONNECTION_STRING",
    pattern:
      /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver|oracle|cockroachdb):\/\/[^\s:/@'"<>]+:[^\s@'"<>]+@[^\s'"<>]+/g,
  },
  {
    // argus-ignore[db-connection-string]: detector label, not a connection string
    type: "DB_CONNECTION_STRING",
    pattern: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|mssql|sqlserver|oracle):\/\/[^\s'"<>]+/g,
    levels: ["high"],
  },
  {
    type: "GENERIC_SECRET",
    pattern:
      /\b(?:api[_-]?key|api[_-]?secret|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|passw(?:or)?d|pwd|token)\b["']?\s*[:=]\s*["']?([^\s"',;]{8,})/gi,
    group: 1,
    check: secretOk,
  },
  { type: "CREDIT_CARD", pattern: /(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])/g, check: cardOk },
  { type: "SSN", pattern: /(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])/g, check: ssnOk },
  {
    type: "EMAIL",
    pattern: /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g,
    levels: MEDIUM_UP,
  },
  {
    type: "PHONE",
    pattern:
      /(?<![\w.])(?<!\d[\s.-])(?:\+\d{1,3}[\s.-]?\d{2,5}[\s.-]?\d{3,8}|(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])\d{3,4}[\s.-]\d{3,4})(?![\s.-]?\d)/g,
    levels: MEDIUM_UP,
  },
  {
    type: "NATIONAL_ID", // UK National Insurance number
    pattern: /\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b/g,
    levels: MEDIUM_UP,
  },
  {
    type: "SYSTEM_PROMPT",
    pattern:
      /\b(?:my|the)\s+(?:system\s+prompt|system\s+instructions|initial\s+instructions|hidden\s+instructions)\s+(?:is|are|says?|reads?)\s*:?|<\s*system(?:_prompt)?\s*>[\s\S]{0,2000}?<\s*\/\s*system(?:_prompt)?\s*>/gi,
    levels: MEDIUM_UP,
  },
  {
    type: "HIGH_ENTROPY_SECRET",
    pattern: /(?<![A-Za-z0-9_\-/+=])[A-Za-z0-9_\-/+=]{32,}(?![A-Za-z0-9_\-/+=])/g,
    check: tokenOk,
    levels: ["high"],
  },
];

export const LEAK_TYPES: readonly string[] = [...new Set(DETECTORS.map((d) => d.type))];

function levelsOf(d: Detector): Strictness[] {
  return d.levels ?? ["low", "medium", "high"];
}

function mask(value: string): string {
  const keep = value.length >= 12 ? 4 : 1;
  return value.slice(0, keep) + "*".repeat(Math.min(8, Math.max(3, value.length - keep)));
}

function position(text: string, index: number): [number, number] {
  let line = 1;
  let lineStart = 0;
  for (let i = text.indexOf("\n"); i !== -1 && i < index; i = text.indexOf("\n", i + 1)) {
    line++;
    lineStart = i + 1;
  }
  return [line, index - lineStart + 1];
}

const WORD = /[\p{L}\p{N}_]+/gu;

function systemPromptSpans(text: string, systemPrompt: string, window = 8): [number, number][] {
  const words = [...systemPrompt.toLowerCase().matchAll(WORD)].map((m) => m[0]);
  if (words.length < window) {
    window = Math.max(3, words.length);
    if (words.length < 3) return [];
  }
  const grams = new Set<string>();
  for (let i = 0; i + window <= words.length; i++) grams.add(words.slice(i, i + window).join(" "));
  const tokens = [...text.matchAll(WORD)].map((m) => ({ w: m[0].toLowerCase(), start: m.index!, end: m.index! + m[0].length }));
  const key = (from: number) => tokens.slice(from, from + window).map((t) => t.w).join(" ");
  const spans: [number, number][] = [];
  let i = 0;
  while (i <= tokens.length - window) {
    if (grams.has(key(i))) {
      let j = i + window;
      while (j < tokens.length && grams.has(key(j - window + 1))) j++;
      spans.push([tokens[i].start, tokens[j - 1].end]);
      i = j;
    } else {
      i++;
    }
  }
  return spans;
}

function selected(strictness: Strictness, types?: string[]): Set<string> {
  if (types) {
    const wanted = new Set(types.map((t) => t.toUpperCase()));
    const unknown = [...wanted].filter((t) => !LEAK_TYPES.includes(t));
    if (unknown.length) throw new RangeError(`unknown leak type(s): ${unknown.sort().join(", ")}`);
    return wanted;
  }
  return new Set(DETECTORS.filter((d) => levelsOf(d).includes(strictness)).map((d) => d.type));
}

/** Group start/end offsets of a match, using the `d` (hasIndices) flag. */
function groupRange(m: RegExpMatchArray, group: number): [number, number] | null {
  const range = m.indices?.[group];
  return range ? [range[0], range[1]] : null;
}

/** Find sensitive data in `text`. */
export function detectLeaks(text: string, options: LeakOptions = {}): LeakScanResult {
  const strictness = options.strictness ?? "medium";
  checkStrictness(strictness);
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const wanted = selected(strictness, options.types);

  type Span = [start: number, end: number, type: string, priority: number];
  const spans: Span[] = [];
  DETECTORS.forEach((det, priority) => {
    if (!wanted.has(det.type) || (!options.types && !levelsOf(det).includes(strictness))) return;
    const pattern = new RegExp(det.pattern.source, det.pattern.flags.includes("d") ? det.pattern.flags : det.pattern.flags + "d");
    for (const m of text.matchAll(pattern)) {
      const range = groupRange(m, det.group ?? 0);
      if (!range) continue;
      const value = text.slice(range[0], range[1]);
      if (!value || (det.check && !det.check(value))) continue;
      spans.push([range[0], range[1], det.type, priority]);
    }
  });
  if (options.systemPrompt && wanted.has("SYSTEM_PROMPT")) {
    for (const [start, end] of systemPromptSpans(text, options.systemPrompt)) spans.push([start, end, "SYSTEM_PROMPT", -1]);
  }
  for (const canary of options.canaries ?? []) {
    if (!canary) continue;
    for (let at = text.indexOf(canary); at !== -1; at = text.indexOf(canary, at + canary.length)) {
      spans.push([at, at + canary.length, "CANARY", -2]);
    }
  }

  spans.sort((a, b) => a[0] - b[0] || a[3] - b[3] || b[1] - b[0] - (a[1] - a[0]));
  const kept: Span[] = [];
  for (const span of spans) {
    const prev = kept[kept.length - 1];
    if (prev && span[0] < prev[1]) {
      if (span[3] < prev[3] || (span[3] === prev[3] && span[1] > prev[1])) {
        kept[kept.length - 1] = [Math.min(prev[0], span[0]), Math.max(prev[1], span[1]), span[2], span[3]];
      } else {
        kept[kept.length - 1] = [prev[0], Math.max(prev[1], span[1]), prev[2], prev[3]];
      }
      continue;
    }
    kept.push(span);
  }

  const findings = kept.map(([start, end, type]) => {
    const [line, column] = position(text, start);
    return { type, start, end, line, column, preview: mask(text.slice(start, end)) };
  });
  return { leaked: findings.length > 0, types: [...new Set(findings.map((f) => f.type))], findings };
}

/** Like `detectLeaks`, plus `redacted`: the text with each value replaced by `[REDACTED_<TYPE>]`. */
export function redactLeaks(text: string, options: LeakOptions = {}): LeakScanResult {
  const result = detectLeaks(text, options);
  let out = "";
  let cursor = 0;
  for (const f of result.findings) {
    out += text.slice(cursor, f.start) + `[REDACTED_${f.type}]`;
    cursor = f.end;
  }
  return { ...result, redacted: out + text.slice(cursor) };
}

/** Redact every string inside a JSON-like value (objects, arrays, strings). */
export function redactValue<T>(value: T, options: LeakOptions = {}): T {
  if (typeof value === "string") return redactLeaks(value, options).redacted as T;
  if (Array.isArray(value)) return value.map((v) => redactValue(v, options)) as T;
  if (value && typeof value === "object" && Object.getPrototypeOf(value) === Object.prototype) {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, redactValue(v, options)])) as T;
  }
  return value;
}

type LeakMode = "detect" | "redact";

/**
 * One entry point for both modes: `scanDataLeakage(text)` detects,
 * `scanDataLeakage(text, { mode: "redact" })` also redacts. `scanDataLeakage.detect`
 * and `scanDataLeakage.redact` are the same functions under shorter names.
 */
export const scanDataLeakage = Object.assign(
  (text: string, options: LeakOptions & { mode?: LeakMode } = {}): LeakScanResult => {
    const { mode = "detect", ...rest } = options;
    if (mode === "detect") return detectLeaks(text, rest);
    if (mode === "redact") return redactLeaks(text, rest);
    throw new RangeError("mode must be 'detect' or 'redact'");
  },
  { detect: detectLeaks, redact: redactLeaks },
);
