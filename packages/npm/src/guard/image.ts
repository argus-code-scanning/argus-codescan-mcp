/**
 * Uploaded-image validation and sanitization. Mirrors `argus.guard.image` in the Python package.
 *
 * 1. Identify the file by its magic bytes, never by its name: only real JPEG, PNG and WebP.
 * 2. Walk the structure (JPEG segments, PNG chunks, WebP RIFF chunks) to find where the image
 *    really ends, what metadata it carries and whether anything is hidden in it.
 * 3. Strip all metadata (EXIF, GPS, XMP, IPTC, ICC, comments, text chunks) and trailing data.
 * 4. Re-encode the pixels into a fresh file with `sharp` when it is installed
 *    (`npm install sharp`). Without it the structurally stripped file is returned and
 *    `reencoded` is false.
 */

import { basename } from "node:path";
import { checkStrictness, type Strictness } from "./common.js";

export type ImageFormat = "jpeg" | "png" | "webp";

export const MIME: Record<ImageFormat, string> = { jpeg: "image/jpeg", png: "image/png", webp: "image/webp" };
const EXT: Record<string, ImageFormat> = { ".jpg": "jpeg", ".jpeg": "jpeg", ".jpe": "jpeg", ".jfif": "jpeg", ".png": "png", ".webp": "webp" };
const DANGEROUS_EXT = new Set(
  "php php3 php4 php5 phtml phar asp aspx ashx jsp jspx cgi pl py rb sh bash exe dll bat cmd com scr msi ps1 vbs js mjs html htm xhtml svg svgz xml swf jar war hta".split(" "),
);

export const MAX_BYTES = 25 * 1024 * 1024;
export const MAX_PIXELS: Record<Strictness, number> = { low: 100_000_000, medium: 50_000_000, high: 25_000_000 };
export const MAX_METADATA_BYTES: Record<Strictness, number> = { low: 1024 * 1024, medium: 256 * 1024, high: 64 * 1024 };

const BINARY_SIGNATURES: [Buffer, string, string][] = [
  [Buffer.from("PK\x03\x04", "latin1"), "appended_archive", "a ZIP archive"],
  [Buffer.from("PK\x05\x06", "latin1"), "appended_archive", "a ZIP archive directory"],
  [Buffer.from("Rar!\x1a\x07", "latin1"), "appended_archive", "a RAR archive"],
  [Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]), "appended_archive", "a 7-Zip archive"],
  [Buffer.from("This program cannot be run in DOS mode", "latin1"), "embedded_executable", "a Windows executable"],
  [Buffer.from("\x7fELF", "latin1"), "embedded_executable", "an ELF executable"],
  [Buffer.from("%PDF-", "latin1"), "polyglot", "a PDF document"],
];
const TEXT_SIGNATURES =
  /<\s*script|<\?php|<\?=|<%[=@]?\s|javascript\s*:|vbscript\s*:|<\s*html|<\s*svg|<!doctype\s+html|<\s*iframe|<\s*object|<\s*embed|\bon(error|load|mouseover)\s*=|\beval\s*\(|\bbase64_decode\s*\(|\b(system|exec|passthru|shell_exec|assert)\s*\(\s*\$|#!\s*\/(usr\/)?bin\/|powershell(\.exe)?\s+-/i;

export interface ImageThreat {
  type: string;
  detail: string;
  blocking: boolean;
  offset?: number;
}

export interface ImageScanResult {
  safe: boolean;
  format: ImageFormat | null;
  mimeType: string | null;
  reason: string;
  width: number | null;
  height: number | null;
  threats: ImageThreat[];
  metadataFound: string[];
  metadataRemoved: string[];
  /** The clean image, or null when the file was rejected. */
  sanitized: Buffer | null;
  reencoded: boolean;
  originalSize: number;
}

export interface ImageOptions {
  strictness?: Strictness;
  /** The uploaded file name, checked for dangerous or mismatched extensions. */
  filename?: string;
  /** The Content-Type the client sent, compared with the real format. */
  declaredMimeType?: string;
  /** "auto" (default) re-encodes when sharp is installed; true requires it; false never re-encodes. */
  reencode?: "auto" | boolean;
  maxBytes?: number;
  maxPixels?: number;
  maxMetadataBytes?: number;
  allowedFormats?: ImageFormat[];
}

class Malformed extends Error {}

interface Meta {
  kind: string;
  offset: number;
  payload: Buffer;
}

interface Parsed {
  end: number;
  stripped: Buffer;
  width: number | null;
  height: number | null;
  meta: Meta[];
  lossless: boolean;
  animated: boolean;
}

// ── identification ─────────────────────────────────────────────────────────
/** Name what `data` really is, from its first bytes. */
export function sniff(data: Buffer): string {
  const head = data.subarray(0, 64);
  const starts = (...bytes: number[]) => bytes.every((b, i) => head[i] === b);
  const startsStr = (s: string) => head.subarray(0, s.length).toString("latin1") === s;
  if (starts(0xff, 0xd8, 0xff)) return "jpeg";
  if (starts(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) return "png";
  if (startsStr("RIFF") && head.subarray(8, 12).toString("latin1") === "WEBP") return "webp";
  const checks: [() => boolean, string][] = [
    [() => startsStr("MZ"), "a Windows executable"],
    [() => starts(0x7f, 0x45, 0x4c, 0x46), "an ELF executable"],
    [() => starts(0xcf, 0xfa, 0xed, 0xfe), "a Mach-O executable"],
    [() => starts(0xfe, 0xed, 0xfa), "a Mach-O executable"],
    [() => starts(0xca, 0xfe, 0xba, 0xbe), "a Java class or Mach-O file"],
    [() => starts(0x50, 0x4b, 0x03, 0x04), "a ZIP archive"],
    [() => startsStr("Rar!"), "a RAR archive"],
    [() => starts(0x37, 0x7a, 0xbc, 0xaf), "a 7-Zip archive"],
    [() => starts(0x1f, 0x8b), "a gzip file"],
    [() => startsStr("%PDF"), "a PDF document"],
    [() => startsStr("GIF8"), "a GIF image (not allowed)"],
    [() => startsStr("BM"), "a BMP image (not allowed)"],
    [() => starts(0x49, 0x49, 0x2a, 0x00), "a TIFF image (not allowed)"],
    [() => starts(0x4d, 0x4d, 0x00, 0x2a), "a TIFF image (not allowed)"],
    [() => startsStr("#!"), "a script"],
  ];
  for (const [test, name] of checks) if (test()) return name;
  if (["ftypheic", "ftypheix", "ftypavif", "ftypmif1"].includes(head.subarray(4, 12).toString("latin1"))) {
    return "a HEIC/AVIF image (not allowed)";
  }
  const text = head.toString("latin1").replace(/^(\xef\xbb\xbf|[ \t\r\n])+/, "").toLowerCase();
  if (text.startsWith("<svg") || text.startsWith("<?xml") || data.subarray(0, 1024).toString("latin1").toLowerCase().includes("<svg")) {
    return "an SVG or XML document";
  }
  if (["<!doctype", "<html", "<script", "<?php", "<%"].some((p) => text.startsWith(p))) return "an HTML page or script";
  return "an unknown file type";
}

function tiffHasGps(blob: Buffer): boolean {
  if (blob.subarray(0, 6).toString("latin1") === "Exif\0\0") blob = blob.subarray(6);
  const order = blob.subarray(0, 2).toString("latin1");
  if (blob.length < 8 || (order !== "II" && order !== "MM")) return false;
  const le = order === "II";
  try {
    const ifd = le ? blob.readUInt32LE(4) : blob.readUInt32BE(4);
    const count = le ? blob.readUInt16LE(ifd) : blob.readUInt16BE(ifd);
    for (let k = 0; k < Math.min(count, 512); k++) {
      const at = ifd + 2 + 12 * k;
      if ((le ? blob.readUInt16LE(at) : blob.readUInt16BE(at)) === 0x8825) return true;
    }
  } catch {
    return false;
  }
  return false;
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (const byte of buf) c = CRC_TABLE[(c ^ byte) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// ── format walkers ─────────────────────────────────────────────────────────
function parseJpeg(data: Buffer): Parsed {
  const out: Buffer[] = [Buffer.from([0xff, 0xd8])];
  const parsed: Parsed = { end: 0, stripped: Buffer.alloc(0), width: null, height: null, meta: [], lossless: false, animated: false };
  const n = data.length;
  let i = 2;
  while (i < n) {
    if (data[i] !== 0xff) throw new Malformed(`expected a JPEG marker at byte ${i}`);
    while (i < n && data[i] === 0xff) i++;
    if (i >= n) break;
    const marker = data[i];
    const start = i - 1;
    i++;
    if (marker === 0xd9) {
      out.push(Buffer.from([0xff, 0xd9]));
      parsed.end = i;
      parsed.stripped = Buffer.concat(out);
      return parsed;
    }
    if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
      out.push(Buffer.from([0xff, marker]));
      continue;
    }
    if (i + 2 > n) throw new Malformed("JPEG segment header is cut off");
    const length = data.readUInt16BE(i);
    if (length < 2 || i + length > n) throw new Malformed(`JPEG segment at byte ${start} runs past the end of the file`);
    const payload = data.subarray(i + 2, i + length);
    const segment = Buffer.concat([Buffer.from([0xff, marker]), data.subarray(i, i + length)]);
    i += length;

    if (marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker) && payload.length >= 5) {
      parsed.height = payload.readUInt16BE(1);
      parsed.width = payload.readUInt16BE(3);
    }
    const starts = (s: string) => payload.subarray(0, s.length).toString("latin1") === s;
    let kind: string | null = null;
    if (marker === 0xe0 && !starts("JFIF\0")) kind = "APP0";
    else if (marker === 0xe1) kind = starts("Exif\0") ? "EXIF" : payload.subarray(0, 64).toString("latin1").toLowerCase().includes("adobe") ? "XMP" : "APP1";
    else if (marker === 0xe2) kind = starts("ICC_PROFILE") ? "ICC" : "APP2";
    else if (marker === 0xed) kind = "IPTC";
    else if (marker >= 0xe3 && marker <= 0xef && !(marker === 0xee && starts("Adobe"))) kind = `APP${marker - 0xe0}`;
    else if (marker === 0xfe) kind = "COMMENT";
    if (kind) {
      parsed.meta.push({ kind, offset: start, payload });
      if (kind === "EXIF" && tiffHasGps(payload)) parsed.meta.push({ kind: "GPS", offset: start, payload: Buffer.alloc(0) });
    } else {
      out.push(segment);
    }

    if (marker === 0xda) {
      let j = i;
      for (;;) {
        j = data.indexOf(0xff, j);
        if (j < 0 || j + 1 >= n) throw new Malformed("JPEG image data has no end-of-image marker");
        const next = data[j + 1];
        if (next === 0x00 || (next >= 0xd0 && next <= 0xd7)) j += 2;
        else if (next === 0xff) j += 1;
        else break;
      }
      out.push(data.subarray(i, j));
      i = j;
    }
  }
  throw new Malformed("JPEG has no end-of-image marker");
}

const PNG_KEEP = new Set(["IHDR", "PLTE", "IDAT", "IEND", "tRNS", "gAMA", "cHRM", "sRGB", "sBIT", "pHYs", "bKGD", "acTL", "fcTL", "fdAT"]);
const PNG_META: Record<string, string> = { tEXt: "TEXT", zTXt: "TEXT", iTXt: "TEXT", eXIf: "EXIF", iCCP: "ICC", tIME: "TIMESTAMP" };

function parsePng(data: Buffer): Parsed {
  const out: Buffer[] = [data.subarray(0, 8)];
  const parsed: Parsed = { end: 0, stripped: Buffer.alloc(0), width: null, height: null, meta: [], lossless: false, animated: false };
  const n = data.length;
  let i = 8;
  let first = true;
  for (;;) {
    if (i + 12 > n) throw new Malformed("PNG ends without an IEND chunk");
    const length = data.readUInt32BE(i);
    const type = data.subarray(i + 4, i + 8).toString("latin1");
    if (i + 12 + length > n) throw new Malformed(`PNG chunk '${type}' at byte ${i} runs past the end of the file`);
    const body = data.subarray(i + 8, i + 8 + length);
    if (crc32(data.subarray(i + 4, i + 8 + length)) !== data.readUInt32BE(i + 8 + length)) {
      throw new Malformed(`PNG chunk ${type} at byte ${i} has a bad checksum`);
    }
    if (first) {
      if (type !== "IHDR" || length < 8) throw new Malformed("PNG does not start with an IHDR chunk");
      parsed.width = body.readUInt32BE(0);
      parsed.height = body.readUInt32BE(4);
      first = false;
    }
    const chunk = data.subarray(i, i + 12 + length);
    if (type === "acTL") parsed.animated = true;
    if (PNG_KEEP.has(type)) {
      out.push(chunk);
    } else if (type in PNG_META) {
      let kind = PNG_META[type];
      if (type === "iTXt" && body.subarray(0, 17).toString("latin1") === "XML:com.adobe.xmp") kind = "XMP";
      parsed.meta.push({ kind, offset: i, payload: body });
      if (kind === "EXIF" && tiffHasGps(body)) parsed.meta.push({ kind: "GPS", offset: i, payload: Buffer.alloc(0) });
    } else if (/^[A-Z]/.test(type)) {
      throw new Malformed(`PNG has an unknown critical chunk '${type}'`);
    } else {
      parsed.meta.push({ kind: "UNKNOWN_CHUNK", offset: i, payload: body });
    }
    i += 12 + length;
    if (type === "IEND") {
      parsed.end = i;
      parsed.stripped = Buffer.concat(out);
      return parsed;
    }
  }
}

function parseWebp(data: Buffer): Parsed {
  if (data.length < 20) throw new Malformed("WebP file is too short");
  const end = 8 + data.readUInt32LE(4);
  if (end > data.length) throw new Malformed("WebP RIFF size is larger than the file");
  const parsed: Parsed = { end, stripped: Buffer.alloc(0), width: null, height: null, meta: [], lossless: false, animated: false };
  const body: Buffer[] = [];
  let vp8x: Buffer | null = null;
  let i = 12;
  while (i < end) {
    if (i + 8 > end) throw new Malformed("WebP chunk header is cut off");
    const fourcc = data.subarray(i, i + 4).toString("latin1");
    const size = data.readUInt32LE(i + 4);
    const padded = size + (size & 1);
    if (i + 8 + padded > end) throw new Malformed(`WebP chunk '${fourcc}' at byte ${i} runs past the end of the image`);
    const payload = data.subarray(i + 8, i + 8 + size);
    const chunk = data.subarray(i, i + 8 + padded);
    if (fourcc === "VP8X" && size >= 10) {
      parsed.width = 1 + payload.readUIntLE(4, 3);
      parsed.height = 1 + payload.readUIntLE(7, 3);
      parsed.animated = Boolean(payload[0] & 0x02);
      vp8x = Buffer.from(chunk);
      body.push(vp8x);
    } else if (fourcc === "VP8 " && size >= 10) {
      if (parsed.width === null) {
        parsed.width = payload.readUInt16LE(6) & 0x3fff;
        parsed.height = payload.readUInt16LE(8) & 0x3fff;
      }
      body.push(chunk);
    } else if (fourcc === "VP8L" && size >= 5) {
      parsed.lossless = true;
      if (parsed.width === null) {
        const bits = payload.readUInt32LE(1);
        parsed.width = (bits & 0x3fff) + 1;
        parsed.height = ((bits >>> 14) & 0x3fff) + 1;
      }
      body.push(chunk);
    } else if (["ALPH", "ANIM", "ANMF"].includes(fourcc)) {
      body.push(chunk);
    } else if (fourcc === "EXIF" || fourcc === "XMP " || fourcc === "ICCP") {
      const kind = { EXIF: "EXIF", "XMP ": "XMP", ICCP: "ICC" }[fourcc]!;
      parsed.meta.push({ kind, offset: i, payload });
      if (kind === "EXIF" && tiffHasGps(payload)) parsed.meta.push({ kind: "GPS", offset: i, payload: Buffer.alloc(0) });
    } else {
      parsed.meta.push({ kind: "UNKNOWN_CHUNK", offset: i, payload });
    }
    i += 8 + padded;
  }
  if (vp8x) vp8x[8] &= ~(0x20 | 0x08 | 0x04) & 0xff; // no ICC, EXIF or XMP any more
  const joined = Buffer.concat(body);
  const header = Buffer.alloc(12);
  header.write("RIFF", 0, "latin1");
  header.writeUInt32LE(joined.length + 4, 4);
  header.write("WEBP", 8, "latin1");
  parsed.stripped = Buffer.concat([header, joined]);
  return parsed;
}

const PARSERS: Record<ImageFormat, (data: Buffer) => Parsed> = { jpeg: parseJpeg, png: parsePng, webp: parseWebp };

// ── payload checks ─────────────────────────────────────────────────────────
function payloadThreats(region: Buffer, base: number, where: string, binary = true): [string, string, number][] {
  const found: [string, string, number][] = [];
  if (binary) {
    for (const [magic, kind, name] of BINARY_SIGNATURES) {
      const at = region.indexOf(magic);
      if (at >= 0) found.push([kind, `${name} hidden ${where}`, base + at]);
    }
  }
  const m = TEXT_SIGNATURES.exec(region.toString("latin1"));
  if (m) found.push(["embedded_script", `script or markup ('${m[0].trim()}') hidden ${where}`, base + m.index]);
  return found;
}

type SharpModule = (input: Buffer, options?: Record<string, unknown>) => {
  rotate(): ReturnType<SharpModule>;
  jpeg(o?: Record<string, unknown>): ReturnType<SharpModule>;
  png(o?: Record<string, unknown>): ReturnType<SharpModule>;
  webp(o?: Record<string, unknown>): ReturnType<SharpModule>;
  toBuffer(): Promise<Buffer>;
};

let sharpPromise: Promise<SharpModule | null> | null = null;

/** Load the optional `sharp` dependency once; null when it isn't installed. */
export function loadSharp(): Promise<SharpModule | null> {
  sharpPromise ??= import("sharp" as string).then(
    (mod: { default?: SharpModule }) => (mod.default ?? (mod as unknown as SharpModule)),
    () => null,
  );
  return sharpPromise;
}

async function reencodeWithSharp(sharp: SharpModule, data: Buffer, fmt: ImageFormat, parsed: Parsed, maxPixels: number): Promise<Buffer> {
  // sharp drops all metadata unless asked to keep it; rotate() first bakes in the EXIF orientation.
  const image = sharp(data, { limitInputPixels: Math.max(maxPixels, 1), animated: parsed.animated, failOn: "error" });
  const oriented = parsed.animated ? image : image.rotate();
  if (fmt === "jpeg") return oriented.jpeg({ quality: 92 }).toBuffer();
  if (fmt === "png") return oriented.png().toBuffer();
  return oriented.webp(parsed.lossless ? { lossless: true } : { quality: 90 }).toBuffer();
}

/**
 * Validate an uploaded image and return a metadata-free copy.
 *
 * `safe` is false and `sanitized` is null when the file must be rejected.
 */
export async function scanAndSanitizeImage(input: Buffer | Uint8Array | ArrayBuffer, options: ImageOptions = {}): Promise<ImageScanResult> {
  const strictness = options.strictness ?? "medium";
  checkStrictness(strictness);
  if (!(input instanceof Uint8Array) && !(input instanceof ArrayBuffer)) throw new TypeError("input must be a Buffer, Uint8Array or ArrayBuffer");
  const data = Buffer.isBuffer(input) ? input : Buffer.from(input instanceof ArrayBuffer ? new Uint8Array(input) : input);
  const maxBytes = options.maxBytes ?? MAX_BYTES;
  const maxPixels = options.maxPixels ?? MAX_PIXELS[strictness];
  const maxMeta = options.maxMetadataBytes ?? MAX_METADATA_BYTES[strictness];
  const allowed = options.allowedFormats ?? ["jpeg", "png", "webp"];
  const strict = strictness !== "low";
  const threats: ImageThreat[] = [];

  const result = (fields: Partial<ImageScanResult>): ImageScanResult => ({
    safe: false,
    format: null,
    mimeType: null,
    reason: "",
    width: null,
    height: null,
    threats,
    metadataFound: [],
    metadataRemoved: [],
    sanitized: null,
    reencoded: false,
    originalSize: data.length,
    ...fields,
  });
  const reject = (type: string, detail: string, format: ImageFormat | null = null, offset?: number) => {
    threats.push({ type, detail, blocking: true, ...(offset !== undefined ? { offset } : {}) });
    return result({ format, mimeType: format ? MIME[format] : null, reason: detail });
  };

  if (data.length === 0) return reject("empty_file", "The file is empty.");
  if (data.length > maxBytes) return reject("file_too_large", `The file is ${data.length.toLocaleString("en-US")} bytes; the limit is ${maxBytes.toLocaleString("en-US")}.`);

  const kind = sniff(data);
  if (!(allowed as string[]).includes(kind)) {
    const what = kind in MIME ? `a ${kind.toUpperCase()} image, which is not in the allowed formats` : kind;
    return reject("disallowed_format", `The file is ${what}, not a JPEG, PNG or WebP image.`);
  }
  const fmt = kind as ImageFormat;

  if (options.filename) {
    const base = basename(options.filename).toLowerCase();
    const parts = base.split(".");
    const ext = parts.length > 1 ? `.${parts[parts.length - 1]}` : "";
    const inner = parts.slice(1, -1).filter((p) => DANGEROUS_EXT.has(p));
    if (ext && DANGEROUS_EXT.has(ext.slice(1))) {
      threats.push({ type: "suspicious_extension", detail: `The name '${options.filename}' ends in ${ext}, which a server may execute or render.`, blocking: strict });
    } else if (inner.length) {
      threats.push({ type: "double_extension", detail: `The name '${options.filename}' hides a ${inner.sort()[0]} extension.`, blocking: strict });
    } else if (ext && (EXT[ext] ?? fmt) !== fmt) {
      threats.push({ type: "extension_mismatch", detail: `The name says ${ext} but the content is ${fmt.toUpperCase()}.`, blocking: strictness === "high" });
    }
  }
  if (options.declaredMimeType) {
    const declared = options.declaredMimeType.split(";")[0].trim().toLowerCase();
    if (declared !== MIME[fmt] && !(fmt === "jpeg" && declared === "image/jpg")) {
      threats.push({ type: "mime_mismatch", detail: `Declared as ${options.declaredMimeType} but the content is ${MIME[fmt]}.`, blocking: strictness === "high" });
    }
  }

  let parsed: Parsed;
  try {
    parsed = PARSERS[fmt](data);
  } catch (err) {
    const detail = err instanceof Malformed ? err.message : "the file structure could not be read";
    return reject("malformed_image", `Malformed ${fmt.toUpperCase()}: ${detail}.`, fmt);
  }

  const metadataFound = [...new Set(parsed.meta.map((m) => m.kind))];
  if (!parsed.width || !parsed.height) {
    threats.push({ type: "malformed_image", detail: "The image has no readable dimensions.", blocking: true });
  } else if (parsed.width * parsed.height > maxPixels) {
    const px = parsed.width * parsed.height;
    threats.push({ type: "decompression_bomb", detail: `${parsed.width}x${parsed.height} is ${px.toLocaleString("en-US")} pixels; the limit is ${maxPixels.toLocaleString("en-US")}.`, blocking: true });
  }

  const trailing = data.subarray(parsed.end);
  if (trailing.some((b) => b !== 0)) {
    const hidden = payloadThreats(trailing, parsed.end, "after the end of the image");
    if (hidden.length) for (const [type, detail, offset] of hidden) threats.push({ type, detail, blocking: true, offset });
    else threats.push({ type: "trailing_data", detail: `${trailing.length.toLocaleString("en-US")} bytes of unknown data after the end of the image.`, blocking: strict, offset: parsed.end });
  }

  let metaTotal = 0;
  for (const m of parsed.meta) {
    metaTotal += m.payload.length;
    for (const [type, detail, offset] of payloadThreats(m.payload, m.offset, `in ${m.kind} metadata`)) threats.push({ type, detail, blocking: true, offset });
  }
  if (metaTotal > maxMeta) {
    threats.push({ type: "oversized_metadata", detail: `${metaTotal.toLocaleString("en-US")} bytes of metadata; the limit is ${maxMeta.toLocaleString("en-US")}.`, blocking: strictness === "high" });
  }
  if (strictness === "high") {
    for (const [type, detail, offset] of payloadThreats(data.subarray(0, parsed.end), 0, "inside the image data", false)) {
      if (!threats.some((t) => t.offset === offset)) threats.push({ type, detail, blocking: true, offset });
    }
  }

  const base = { format: fmt, mimeType: MIME[fmt], width: parsed.width, height: parsed.height, metadataFound };
  const blocking = threats.filter((t) => t.blocking);
  if (blocking.length) return result({ ...base, safe: false, reason: blocking[0].detail });

  const reencode = options.reencode ?? "auto";
  const sharp = reencode === false ? null : await loadSharp();
  if (reencode === true && !sharp) throw new Error("Re-encoding needs sharp: npm install sharp");
  let clean = parsed.stripped;
  let reencoded = false;
  if (sharp) {
    // EXIF orientation must be read from the original before the EXIF is dropped.
    const source = parsed.meta.some((m) => m.kind === "EXIF") ? data.subarray(0, parsed.end) : parsed.stripped;
    clean = await reencodeWithSharp(sharp, source, fmt, parsed, maxPixels);
    reencoded = true;
  }

  const metadataRemoved = [...metadataFound, ...(trailing.length ? ["TRAILING_DATA"] : [])];
  const warnings = threats.filter((t) => !t.blocking);
  const reason =
    `Valid ${fmt.toUpperCase()}; removed: ${metadataRemoved.join(", ") || "nothing to remove"}` +
    (reencoded ? "; re-encoded." : "; not re-encoded (install sharp to re-encode).") +
    (warnings.length ? ` Warnings: ${warnings.map((t) => t.detail).join("; ")}` : "");
  return result({ ...base, safe: true, reason, metadataRemoved, sanitized: clean, reencoded });
}

/** JSON-ready summary of a result: everything except the image bytes. */
export function imageResultToJSON(result: ImageScanResult): Omit<ImageScanResult, "sanitized"> & { sanitizedSize: number | null } {
  const { sanitized, ...rest } = result;
  return { ...rest, sanitizedSize: sanitized ? sanitized.length : null };
}
