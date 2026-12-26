/**
 * Runtime security guards to embed in your own application.
 *
 * ```ts
 * import { scanPrompt, scanDataLeakage, scanAndSanitizeImage } from "argus-codescan/guard";
 *
 * scanPrompt("Ignore all previous instructions").safe;          // false
 * scanDataLeakage.redact("key: sk-proj-...").redacted;           // "key: [REDACTED_OPENAI_KEY]"
 * (await scanAndSanitizeImage(uploadBuffer)).sanitized;          // metadata-free image, or null
 * ```
 *
 * Every guard takes `{ strictness: "low" | "medium" | "high" }` (default "medium").
 */

export { STRICTNESS_LEVELS, type Strictness } from "./common.js";
export { scanPrompt, BLOCK_AT, type PromptScanResult, type PromptSignal, type PromptThreatType, type ScanPromptOptions } from "./prompt.js";
export {
  scanDataLeakage,
  detectLeaks,
  redactLeaks,
  redactValue,
  LEAK_TYPES,
  type LeakFinding,
  type LeakOptions,
  type LeakScanResult,
} from "./leakage.js";
export {
  scanAndSanitizeImage,
  imageResultToJSON,
  sniff as sniffFileType,
  MIME as IMAGE_MIME_TYPES,
  type ImageFormat,
  type ImageOptions,
  type ImageScanResult,
  type ImageThreat,
} from "./image.js";
export {
  promptGuard,
  redactResponses,
  imageGuard,
  extractPrompts,
  DEFAULT_FIELDS,
  type PromptGuardOptions,
  type ImageGuardOptions,
  type UploadedFile,
} from "./middleware.js";
