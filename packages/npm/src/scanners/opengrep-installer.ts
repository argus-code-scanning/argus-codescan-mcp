import { chmodSync, createWriteStream, existsSync, mkdirSync, renameSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { pipeline } from "node:stream/promises";
import { Readable } from "node:stream";
import { networkDisabled } from "./osv-deps.js";

const OPENGREP_VERSION = "v1.25.0";
const CACHE_DIR = join(homedir(), ".argus-codescan", "bin");
/** Give up on a stalled download instead of hanging the scan. */
const DOWNLOAD_TIMEOUT_MS = 120_000;

interface PlatformAsset {
  asset: string;
  exeName: string;
}

function resolvePlatformAsset(): PlatformAsset | null {
  const { platform, arch } = process;
  if (platform === "darwin" && arch === "arm64") {
    return { asset: "opengrep_osx_arm64", exeName: "opengrep" };
  }
  if (platform === "darwin" && arch === "x64") {
    return { asset: "opengrep_osx_x86", exeName: "opengrep" };
  }
  if (platform === "linux" && arch === "arm64") {
    return { asset: "opengrep_manylinux_aarch64", exeName: "opengrep" };
  }
  if (platform === "linux" && arch === "x64") {
    return { asset: "opengrep_manylinux_x86", exeName: "opengrep" };
  }
  if (platform === "win32" && arch === "x64") {
    return { asset: "opengrep_windows_x86.exe", exeName: "opengrep.exe" };
  }
  return null;
}

export function opengrepCachePath(): string | null {
  const platform = resolvePlatformAsset();
  if (!platform) return null;
  return join(CACHE_DIR, platform.exeName);
}

/**
 * Download Opengrep (Semgrep-compatible) binary — no pip/Python required.
 * Skipped with --no-network / ARGUS_NO_NETWORK=1. Prints one line to stderr before the
 * one-time download, writes to a temporary file and renames it, so a cancelled download
 * never leaves a broken binary in the cache.
 */
export async function ensureOpengrepBinary(
  log: (line: string) => void = (line) => console.error(line),
): Promise<string | null> {
  const platform = resolvePlatformAsset();
  if (!platform) return null;

  const dest = join(CACHE_DIR, platform.exeName);
  if (existsSync(dest)) return dest;
  if (networkDisabled()) return null;

  mkdirSync(CACHE_DIR, { recursive: true });

  const url =
    `https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}/${platform.asset}`;

  log(
    `Downloading Opengrep ${OPENGREP_VERSION} for SAST (one time) to ${CACHE_DIR} ... ` +
      "use --no-network to skip.",
  );
  const partial = `${dest}.download`;
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS) });
    if (!response.ok || !response.body) {
      log(`Opengrep download failed (HTTP ${response.status}); continuing without it.`);
      return null;
    }
    await pipeline(Readable.fromWeb(response.body as never), createWriteStream(partial));
    chmodSync(partial, 0o755);
    renameSync(partial, dest);
    return dest;
  } catch (err) {
    rmSync(partial, { force: true });
    log(`Opengrep download failed (${(err as Error).message}); continuing without it.`);
    return null;
  }
}

export function isOpengrepSupportedPlatform(): boolean {
  return resolvePlatformAsset() !== null;
}
