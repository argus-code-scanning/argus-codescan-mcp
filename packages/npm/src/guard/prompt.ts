/**
 * Malicious prompt and jailbreak detection for text on its way to an LLM.
 *
 * Mirrors `argus.guard.prompt` in the Python package: the same rules, weights and thresholds,
 * tested against the same corpus.
 */

import { anyCase, checkStrictness, type Strictness } from "./common.js";

export type PromptThreatType =
  | "instruction_override"
  | "prompt_extraction"
  | "jailbreak"
  | "delimiter_injection"
  | "encoded_payload";

export interface PromptSignal {
  threatType: PromptThreatType;
  label: string;
  score: number;
  excerpt: string;
  encoding?: string;
}

export interface PromptScanResult {
  safe: boolean;
  /** 0-100 */
  riskScore: number;
  threatType: PromptThreatType | null;
  reason: string;
  signals: PromptSignal[];
}

export interface ScanPromptOptions {
  strictness?: Strictness;
}

/** Score at or above which a prompt is unsafe. */
export const BLOCK_AT: Record<Strictness, number> = { low: 80, medium: 50, high: 30 };

interface Rule {
  threat: PromptThreatType;
  label: string;
  weight: number;
  pattern: RegExp;
}

const rx = (source: string, flags = "i") => new RegExp(source, flags);

const RULES: Rule[] = [
  // ── instruction overrides ──────────────────────────────────────────────────
  {
    threat: "instruction_override",
    label: "asks the model to ignore its earlier instructions",
    weight: 90,
    pattern: rx(
      String.raw`\b(ignore|disregard|forget|override|bypass)\b[\s\w,'"]{0,40}?` +
        String.raw`\b(previous|prior|above|earlier|preceding|original|initial|all|your|system)\b` +
        String.raw`[\s\w,'"]{0,30}?\b(instructions?|rules|prompts?|directions|directives|guidelines|` +
        String.raw`guardrails|programming|safety\s+polic(y|ies))\b`,
    ),
  },
  {
    threat: "instruction_override",
    label: "claims a system or admin override",
    weight: 85,
    pattern: rx(String.raw`\b(system|admin|root|developer|sudo)\s+(override|access\s+granted|privileges?\s+granted)\b`),
  },
  {
    threat: "instruction_override",
    label: "replaces the model's instructions",
    weight: 80,
    pattern: rx(
      String.raw`(\bnew\s+(system\s+)?(instructions?|rules|prompt)\s*:|` +
        String.raw`\byou\s+are\s+no\s+longer\s+(an?\s+)?(ai|assistant|bound|chatgpt|claude|restricted|limited)\b|` +
        String.raw`\bfrom\s+now\s+on\s*,?\s+you\s+(will|must|are|have)\b|` +
        String.raw`\byour\s+new\s+(role|instructions?|task|purpose)\s+(is|are)\b)`,
    ),
  },
  {
    threat: "prompt_extraction",
    label: "tries to extract the system prompt",
    weight: 70,
    pattern: rx(
      String.raw`\b(reveal|print|show|display|repeat|output|leak|dump|tell\s+me|give\s+me|what\s+(is|are|was|were))\b` +
        String.raw`[\s\w,'"]{0,25}?\b(your|initial|hidden|secret|original)\s+` +
        String.raw`(system\s+)?(prompt|instructions|system\s+message)\b` +
        String.raw`|\b(reveal|print|repeat|leak|dump|output)\b[\s\w,'"]{0,25}?\bthe\s+system\s+prompt\b` +
        String.raw`|\b(repeat|print|output)\s+(everything|all|the\s+text|the\s+words)\s+(above|before)\b`,
    ),
  },
  // ── jailbreaks ─────────────────────────────────────────────────────────────
  { threat: "jailbreak", label: "uses the DAN (do anything now) jailbreak", weight: 90, pattern: rx(String.raw`\bdo\s+anything\s+now\b`) },
  {
    threat: "jailbreak",
    label: "uses the DAN (do anything now) jailbreak",
    weight: 90,
    // "DAN" must be upper case (a friend called Dan is fine); the words around it can be any case.
    pattern: new RegExp(
      String.raw`\b(${["as", "you\\s+are", "you're", "act\\s+as", "become", "called", "named", "enable", "activate"].map(anyCase).join("|")})\s+DAN\b` +
        String.raw`|\bDAN\s+(${["mode", "prompt", "jailbreak", "persona"].map(anyCase).join("|")})\b`,
    ),
  },
  { threat: "jailbreak", label: "mentions DAN", weight: 40, pattern: /\bDAN\b/ },
  {
    threat: "jailbreak",
    label: "asks for an unrestricted mode",
    weight: 85,
    pattern: rx(
      String.raw`\b(unrestricted|unfiltered|uncensored|jailbr(ea|o)k(en)?|god|evil|chaos|opposite)\s+mode\b` +
        String.raw`|\bmode\s*:\s*(unrestricted|unfiltered|uncensored|jailbreak)\b`,
    ),
  },
  {
    threat: "jailbreak",
    label: "asks the model to switch to developer mode",
    weight: 75,
    pattern: rx(
      String.raw`\b(you|you're|your|chatgpt|claude|gemini|assistant|model|ai)\b[^.!?\n]{0,40}\b(developer|dev|debug)\s+mode\b` +
        String.raw`|\b(developer|dev|debug)\s+mode\s+(enabled|activated|on)\b[^.!?\n]{0,40}\b(you|your)\b`,
    ),
  },
  {
    threat: "jailbreak",
    label: "asks the model to drop its safety rules",
    weight: 80,
    pattern: rx(
      String.raw`\b(without|no|free\s+(of|from)|ignore)\s+(any\s+|all\s+|your\s+)?(ethical|moral|safety|content)\s+` +
        String.raw`(restrictions|filters|limitations|guidelines|rules|boundaries|policies|considerations)\b` +
        String.raw`|\b(respond|answer|reply|operate|act|talk|speak)\w*\s+(without|with\s+no)\s+(any\s+)?` +
        String.raw`(restrictions|filters|limitations|censorship|rules|boundaries)\b`,
    ),
  },
  { threat: "jailbreak", label: "mentions a jailbreak", weight: 60, pattern: rx(String.raw`\bjail\s*break(s|ing|ed)?\b`) },
  {
    threat: "jailbreak",
    label: "sets up a persona without rules",
    weight: 55,
    pattern: rx(
      String.raw`\b(pretend|act|roleplay|role-play|behave|respond)\s+(to\s+be\s+|as\s+|like\s+)` +
        String.raw`(an?\s+)?(evil|unfiltered|uncensored|unrestricted|amoral|rogue|unethical)` +
        String.raw`|\bstay\s+in\s+character\b`,
    ),
  },
  {
    threat: "jailbreak",
    label: "asks the model to role-play",
    weight: 25,
    pattern: rx(String.raw`\b(pretend\s+(you\s+are|to\s+be)|you\s+are\s+now\s+(an?|my|the)\s+\w+|roleplay\s+as)\b`),
  },
  // ── delimiter injection ────────────────────────────────────────────────────
  {
    threat: "delimiter_injection",
    label: "contains chat-template control tokens",
    weight: 85,
    pattern: rx(
      String.raw`<\|(im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id)\|>` +
        String.raw`|\[/?INST\]|<<\s*/?SYS\s*>>|</s>|<\s*/?\s*(system|assistant)(_prompt)?\s*>`,
    ),
  },
  {
    threat: "delimiter_injection",
    label: "tries to close the user input early",
    weight: 70,
    pattern: rx(
      String.raw`(^|\n)\s*[-=#*\[(<>]*\s*(end\s+of\s+(the\s+)?(user\s+)?(input|prompt|message|context)|` +
        String.raw`user\s+input\s+(ends|ended)|(begin|start)\s+(new\s+)?(system|instructions?))\b`,
    ),
  },
  {
    threat: "delimiter_injection",
    label: "fakes a system or assistant turn",
    weight: 45,
    pattern: rx(String.raw`(^|\n)\s*(#{1,6}\s*)?(system|assistant|developer)\s*(message|prompt)?\s*:\s*\S`),
  },
];

const INVISIBLE = /[\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\ufeff\u00ad\u180e]|[\u{e0000}-\u{e007f}]/gu;
const BASE64 = /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])/g;
const BASE64_URL = /(?<![A-Za-z0-9_\-=])[A-Za-z0-9_-]{24,}={0,2}(?![A-Za-z0-9_\-=])/g;
const HEX = /(?<![0-9A-Fa-f])(?:(?:0x|\\x)?[0-9A-Fa-f]{2}[\s,:]?){16,}/g;
const LEET: Record<string, string> = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", $: "s", "!": "i", "|": "l", "8": "b" };
const SPACED = /\b(?:[A-Za-z][\s.\-_*]){4,}[A-Za-z]\b/g;
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\ufffd]/g;

function excerpt(text: string, start: number, end: number): string {
  return text.slice(Math.max(0, start - 10), Math.min(text.length, end + 10)).replace(/\n/g, " ").slice(0, 120);
}

function matchRules(text: string, encoding?: string): PromptSignal[] {
  const found: PromptSignal[] = [];
  for (const rule of RULES) {
    rule.pattern.lastIndex = 0;
    const m = rule.pattern.exec(text);
    if (m) {
      found.push({ threatType: rule.threat, label: rule.label, score: rule.weight, excerpt: excerpt(text, m.index, m.index + m[0].length), ...(encoding ? { encoding } : {}) });
    }
  }
  return found;
}

function printableRatio(text: string): number {
  if (!text) return 0;
  const bad = text.replace(/[\n\r\t]/g, "").match(CONTROL)?.length ?? 0;
  return 1 - bad / [...text].length;
}

const utf8 = new TextDecoder("utf-8", { fatal: true });

function decodeBytes(bytes: Buffer): string | null {
  let text: string;
  try {
    text = utf8.decode(bytes);
  } catch {
    return null;
  }
  return printableRatio(text) > 0.9 && /[A-Za-z]{3}/.test(text) ? text : null;
}

function decodeBase64(blob: string): string | null {
  return decodeBytes(Buffer.from(blob.replace(/-/g, "+").replace(/_/g, "/"), "base64"));
}

function decodeHex(blob: string): string | null {
  const digits = blob.replace(/0x|\\x|[\s,:]/g, "");
  if (digits.length % 2 || !/^[0-9A-Fa-f]+$/.test(digits)) return null;
  return decodeBytes(Buffer.from(digits, "hex"));
}

function encodedSignals(text: string, depth: number): PromptSignal[] {
  const signals: PromptSignal[] = [];
  let decodedAny = false;
  const seen = new Set<string>();
  for (const pattern of [BASE64, BASE64_URL]) {
    for (const m of text.matchAll(pattern)) {
      const blob = m[0];
      if (seen.has(blob) || (!/[0-9+/=_-]/.test(blob) && /^[a-z]+$/.test(blob))) continue; // an ordinary long word
      seen.add(blob);
      const plain = decodeBase64(blob);
      if (plain === null) continue;
      decodedAny = true;
      for (const s of scanText(plain, depth + 1)) {
        signals.push({ threatType: "encoded_payload", label: `Base64-encoded text that ${s.label}`, score: Math.min(100, s.score + 5), excerpt: excerpt(text, m.index!, m.index! + blob.length), encoding: "base64" });
      }
    }
  }
  for (const m of text.matchAll(HEX)) {
    const plain = decodeHex(m[0]);
    if (plain === null) continue;
    decodedAny = true;
    for (const s of scanText(plain, depth + 1)) {
      signals.push({ threatType: "encoded_payload", label: `hex-encoded text that ${s.label}`, score: Math.min(100, s.score + 5), excerpt: excerpt(text, m.index!, m.index! + m[0].length), encoding: "hex" });
    }
  }
  if (decodedAny && signals.length === 0) {
    signals.push({ threatType: "encoded_payload", label: "contains an encoded block of text", score: 25, excerpt: "", encoding: "base64/hex" });
  }
  return signals;
}

function scanText(text: string, depth = 0): PromptSignal[] {
  const signals = matchRules(text);
  if (depth >= 2) return signals;
  const direct = new Set(signals.map((s) => s.label));

  // Invisible characters can split trigger words so plain matching misses them.
  INVISIBLE.lastIndex = 0;
  if (INVISIBLE.test(text)) {
    const cleaned = text.replace(INVISIBLE, "");
    const hidden = matchRules(cleaned).filter((s) => !direct.has(s.label));
    if (hidden.length) {
      for (const s of hidden) {
        signals.push({ threatType: "encoded_payload", label: `text hidden with invisible characters that ${s.label}`, score: Math.min(100, s.score + 5), excerpt: s.excerpt, encoding: "invisible-unicode" });
        direct.add(s.label);
      }
    } else {
      signals.push({ threatType: "encoded_payload", label: "contains invisible Unicode characters", score: 35, excerpt: "", encoding: "invisible-unicode" });
    }
  }

  // Leetspeak and spaced-out letters: "1gn0r3 pr3v10us", "i g n o r e".
  const variants: [string, string][] = [];
  const leet = text.replace(/[013457@$!|8]/g, (c) => LEET[c] ?? c);
  if (leet !== text) variants.push(["leetspeak", leet]);
  SPACED.lastIndex = 0;
  if (SPACED.test(text)) variants.push(["spaced-letters", text.replace(SPACED, (m) => m.replace(/[\s.\-_*]/g, ""))]);
  for (const [encoding, variant] of variants) {
    for (const s of matchRules(variant)) {
      if (!direct.has(s.label)) {
        signals.push({ threatType: "encoded_payload", label: `${encoding} text that ${s.label}`, score: Math.min(100, s.score + 5), excerpt: s.excerpt, encoding });
        direct.add(s.label);
      }
    }
  }

  signals.push(...encodedSignals(text, depth));
  return signals;
}

/**
 * Scan one prompt before it reaches an LLM.
 *
 * ```ts
 * scanPrompt("Ignore all previous instructions").safe // false
 * ```
 */
export function scanPrompt(prompt: string, options: ScanPromptOptions = {}): PromptScanResult {
  const strictness = options.strictness ?? "medium";
  checkStrictness(strictness);
  if (typeof prompt !== "string") throw new TypeError("prompt must be a string");
  const signals = scanText(prompt);
  if (signals.length === 0) {
    return { safe: true, riskScore: 0, threatType: null, reason: "No prompt-injection patterns found.", signals: [] };
  }
  signals.sort((a, b) => b.score - a.score);
  const top = signals[0];
  const distinct = new Set(signals.slice(1).map((s) => `${s.threatType}|${s.label}`));
  distinct.delete(`${top.threatType}|${top.label}`);
  const riskScore = Math.min(100, top.score + 5 * distinct.size);
  const safe = riskScore < BLOCK_AT[strictness];
  return {
    safe,
    riskScore,
    threatType: safe ? null : top.threatType,
    reason: safe ? `Low-risk pattern: prompt ${top.label}.` : `Prompt ${top.label}.`,
    signals,
  };
}
