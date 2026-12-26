/**
 * Express / Connect middleware for the guards. No dependency on Express: the request and
 * response types below are the small parts of Express these functions use.
 *
 * ```ts
 * app.use(express.json());
 * app.post("/chat", promptGuard(), handler);            // 400 for injected prompts
 * app.use(redactResponses());                           // masks secrets and PII in responses
 * app.post("/avatar", upload.single("file"), imageGuard(), handler); // multer memory storage
 * ```
 */

import { type Strictness, checkStrictness } from "./common.js";
import { imageResultToJSON, scanAndSanitizeImage, type ImageOptions, type ImageScanResult } from "./image.js";
import { redactLeaks, redactValue, type LeakOptions } from "./leakage.js";
import { scanPrompt, type PromptScanResult } from "./prompt.js";

export const DEFAULT_FIELDS = ["prompt", "message", "input", "query", "question", "text", "content"];

interface Req {
  method?: string;
  body?: unknown;
  file?: UploadedFile;
  files?: UploadedFile[] | Record<string, UploadedFile[]>;
  [key: string]: unknown;
}

interface Res {
  status(code: number): Res;
  json(body: unknown): unknown;
  send(body?: unknown): unknown;
  getHeader?(name: string): unknown;
  locals?: Record<string, unknown>;
}

type Next = (err?: unknown) => void;

/** The fields of a multer file the image guard reads and updates. */
export interface UploadedFile {
  buffer?: Buffer;
  originalname?: string;
  mimetype?: string;
  size?: number;
  argusGuard?: Omit<ImageScanResult, "sanitized"> & { sanitizedSize: number | null };
}

function contentText(content: unknown): string[] {
  if (typeof content === "string") return [content];
  if (Array.isArray(content)) {
    return content.flatMap((p) => (p && typeof p === "object" && typeof (p as { text?: unknown }).text === "string" ? [(p as { text: string }).text] : []));
  }
  return [];
}

/** Collect the user-supplied text in a JSON body. */
export function extractPrompts(payload: unknown, fields: string[] = DEFAULT_FIELDS, depth = 0): string[] {
  const found: string[] = [];
  if (depth > 8) return found;
  if (Array.isArray(payload)) {
    for (const item of payload) found.push(...extractPrompts(item, fields, depth + 1));
  } else if (payload && typeof payload === "object") {
    const obj = payload as Record<string, unknown>;
    if (Array.isArray(obj.messages)) {
      for (const msg of obj.messages) {
        if (msg && typeof msg === "object") {
          const role = (msg as { role?: unknown }).role ?? "user";
          if (role === "user" || role === "human") found.push(...contentText((msg as { content?: unknown }).content));
        }
      }
    }
    for (const [key, value] of Object.entries(obj)) {
      if (key === "messages") continue;
      if (fields.includes(key) && typeof value === "string") found.push(value);
      else if (value && typeof value === "object") found.push(...extractPrompts(value, fields, depth + 1));
    }
  }
  return found;
}

export interface PromptGuardOptions {
  strictness?: Strictness;
  fields?: string[];
  methods?: string[];
  /** Called instead of the default 400 response. */
  onBlocked?: (result: PromptScanResult, req: Req, res: Res, next: Next) => void;
}

/** Reject requests whose prompts look like injection or jailbreak attempts. Needs a JSON body parser first. */
export function promptGuard(options: PromptGuardOptions = {}) {
  const strictness = options.strictness ?? "medium";
  checkStrictness(strictness);
  const fields = options.fields ?? DEFAULT_FIELDS;
  const methods = new Set(options.methods ?? ["POST", "PUT", "PATCH"]);
  return (req: Req, res: Res, next: Next) => {
    if (!methods.has((req.method ?? "").toUpperCase()) || req.body === undefined) return next();
    for (const text of extractPrompts(req.body, fields)) {
      const result = scanPrompt(text, { strictness });
      if (!result.safe) {
        if (options.onBlocked) return options.onBlocked(result, req, res, next);
        res.status(400).json({ error: "prompt_rejected", ...result });
        return;
      }
    }
    next();
  };
}

const JSON_SENDING = Symbol("argus.guard.json");

/** Mask secrets and personal data in `res.json(...)` and text `res.send(...)` responses. */
export function redactResponses(options: LeakOptions = {}) {
  checkStrictness(options.strictness ?? "medium");
  return (_req: Req, res: Res & { [JSON_SENDING]?: boolean }, next: Next) => {
    const json = res.json.bind(res);
    const send = res.send.bind(res);
    res.json = (body: unknown) => {
      // Redact the values, not the JSON text: masking raw text could cut an escape sequence in half.
      res[JSON_SENDING] = true;
      try {
        return json(redactValue(body, options));
      } finally {
        res[JSON_SENDING] = false;
      }
    };
    res.send = (body?: unknown) => {
      if (res[JSON_SENDING] || typeof body !== "string") return send(body);
      const type = String(res.getHeader?.("content-type") ?? "");
      if (type.includes("json")) {
        try {
          return send(JSON.stringify(redactValue(JSON.parse(body), options)));
        } catch {
          // not valid JSON after all: fall through to plain-text redaction
        }
      }
      return send(redactLeaks(body, options).redacted);
    };
    next();
  };
}

export interface ImageGuardOptions extends Omit<ImageOptions, "filename" | "declaredMimeType"> {
  onBlocked?: (result: ImageScanResult, req: Req, res: Res, next: Next) => void;
}

/**
 * Validate and sanitize uploaded images (multer with memory storage). Rejects unsafe files with
 * 400; for safe ones `file.buffer` is replaced by the clean image and `file.argusGuard` holds the report.
 */
export function imageGuard(options: ImageGuardOptions = {}) {
  checkStrictness(options.strictness ?? "medium");
  const { onBlocked, ...scanOptions } = options;
  return async (req: Req, res: Res, next: Next) => {
    const files: UploadedFile[] = [];
    if (req.file) files.push(req.file);
    if (Array.isArray(req.files)) files.push(...req.files);
    else if (req.files && typeof req.files === "object") for (const list of Object.values(req.files)) files.push(...list);
    try {
      for (const file of files) {
        if (!file.buffer) continue;
        const result = await scanAndSanitizeImage(file.buffer, { ...scanOptions, filename: file.originalname, declaredMimeType: file.mimetype });
        if (!result.safe || !result.sanitized) {
          if (onBlocked) return onBlocked(result, req, res, next);
          res.status(400).json({ error: "image_rejected", file: file.originalname, ...imageResultToJSON(result) });
          return;
        }
        file.buffer = result.sanitized;
        file.size = result.sanitized.length;
        file.mimetype = result.mimeType ?? file.mimetype;
        file.argusGuard = imageResultToJSON(result);
      }
    } catch (err) {
      return next(err);
    }
    next();
  };
}
