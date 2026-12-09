import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// The cache lives under the home folder, read when the module loads: point it at a temp
// folder and import the module fresh in each test.
let home: string;
const saved = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE, NET: process.env.ARGUS_NO_NETWORK };

async function load() {
  vi.resetModules();
  return import("../src/scanners/opengrep-installer.js");
}

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "argus-opengrep-"));
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  delete process.env.ARGUS_NO_NETWORK;
});

afterEach(() => {
  vi.unstubAllGlobals();
  for (const [key, value] of [["HOME", saved.HOME], ["USERPROFILE", saved.USERPROFILE], ["ARGUS_NO_NETWORK", saved.NET]] as const) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  rmSync(home, { recursive: true, force: true });
});

describe("ensureOpengrepBinary", () => {
  it("does not download with ARGUS_NO_NETWORK=1", async () => {
    const { ensureOpengrepBinary, isOpengrepSupportedPlatform } = await load();
    if (!isOpengrepSupportedPlatform()) return;
    process.env.ARGUS_NO_NETWORK = "1";
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const log = vi.fn();

    expect(await ensureOpengrepBinary(log)).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
    expect(log).not.toHaveBeenCalled();
  });

  it("says it is downloading, then saves the binary", async () => {
    const { ensureOpengrepBinary, isOpengrepSupportedPlatform } = await load();
    if (!isOpengrepSupportedPlatform()) return;
    vi.stubGlobal("fetch", vi.fn(async () => new Response("binary")));
    const log = vi.fn();

    const path = await ensureOpengrepBinary(log);
    expect(path).not.toBeNull();
    expect(existsSync(path!)).toBe(true);
    expect(log).toHaveBeenCalledTimes(1);
    expect(log.mock.calls[0][0]).toMatch(/Downloading Opengrep .*--no-network to skip/);
  });

  it("leaves nothing in the cache when the download fails", async () => {
    const { ensureOpengrepBinary, isOpengrepSupportedPlatform } = await load();
    if (!isOpengrepSupportedPlatform()) return;
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("network down"); }));
    const log = vi.fn();

    expect(await ensureOpengrepBinary(log)).toBeNull();
    expect(log.mock.calls.at(-1)?.[0]).toMatch(/download failed \(network down\)/);
    const bin = join(home, ".argus-codescan", "bin");
    expect(existsSync(bin) ? readdirSync(bin) : []).toEqual([]);
  });
});
