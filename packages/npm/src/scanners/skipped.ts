/**
 * Files a scan was expected to read but did not, so a clean result can say what it covered (#420).
 * argus-languages keeps the same reasons and depth limit in skipped.py; tests in both packages
 * fail when the two differ.
 */
import { lstatSync, statSync } from "node:fs";
import { dirname, relative, sep } from "node:path";
import type { ScanResult } from "./types.js";

/** Folders nested deeper than this below the scan root are not entered. */
export const MAX_SCAN_DEPTH = 16;

export const SKIP_REASONS = [
  "unreadable", "too-deep", "symlink", "not-a-regular-file", "outside-root", "too-large",
] as const;
export type SkipReason = (typeof SKIP_REASONS)[number];

export interface SkippedFile {
  path: string;
  reason: SkipReason;
}

/** Same keys as the argus-scan JSON, so one consumer can read both reports. */
export interface SkipMetadata {
  skipped_files: SkippedFile[];
  skipped_count: number;
  /** Entries left out on purpose by the ignore lists (node_modules, hidden folders). */
  ignored_count: number;
}

const MAX_LISTED_IN_TEXT = 10;

/** Folder that reported paths are relative to: the target, or its parent when it is not a folder. */
export function reportRoot(target: string): string {
  try {
    return lstatSync(target).isDirectory() ? target : dirname(target);
  } catch {
    return dirname(target);
  }
}

/** Whether a symlink leads to a folder. Reads nothing behind the link. */
export function isDirectoryLink(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

/** Skipped paths of one scan, each path and reason once. */
export class SkipLog {
  private readonly entries = new Map<string, SkippedFile>();
  ignored = 0;

  /** `root` is the folder reported paths are relative to. */
  constructor(private readonly root = "") {}

  add(path: string, reason: SkipReason): void {
    const shown = this.root ? relative(this.root, path) || "." : path;
    const entry = { path: shown.split(sep).join("/"), reason };
    this.entries.set(`${entry.path}\0${reason}`, entry);
  }

  /** Take over the skipped files another scan of the same target reported. */
  extend(metadata: SkipMetadata | undefined): void {
    if (!metadata) return;
    for (const entry of metadata.skipped_files) this.entries.set(`${entry.path}\0${entry.reason}`, entry);
    this.ignored = Math.max(this.ignored, metadata.ignored_count);
  }

  /** Undefined when nothing was skipped, so such reports don't change. */
  toMetadata(): SkipMetadata | undefined {
    if (this.entries.size === 0) return undefined;
    const files = [...this.entries.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, entry]) => entry);
    return { skipped_files: files, skipped_count: files.length, ignored_count: this.ignored };
  }

  /** Add the skipped files to a result, next to the ones it already has. */
  attach(result: ScanResult): void {
    this.extend(result.metadata);
    const metadata = this.toMetadata();
    if (metadata) result.metadata = metadata;
  }
}

/** One line for text output, over every result; undefined if nothing was skipped. */
export function skippedLine(results: ScanResult[]): string | undefined {
  const log = new SkipLog();
  for (const result of results) log.extend(result.metadata);
  const skipped = log.toMetadata()?.skipped_files;
  if (!skipped) return undefined;
  const shown = skipped
    .slice(0, MAX_LISTED_IN_TEXT)
    // A file name can hold newlines or terminal escapes; keep the note on one plain line.
    .map((s) => `${s.path.replace(/(?! )[\p{C}\p{Z}]/gu, "?")} (${s.reason.replaceAll("-", " ")})`)
    .join(", ");
  const more = skipped.length - MAX_LISTED_IN_TEXT;
  return (
    `Skipped ${skipped.length} ${skipped.length === 1 ? "path" : "paths"} ` +
    `(not scanned by the built-in scanners): ${shown}${more > 0 ? `, +${more} more` : ""}`
  );
}
