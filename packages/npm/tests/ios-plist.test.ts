import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "vitest";
import { runNativeSast } from "../src/scanners/native-sast.js";

test("reports iOS plist findings in native and cross-platform layouts", async () => {
  const root = await mkdtemp(join(tmpdir(), "argus-plist-"));
  try {
    for (const app of ["Runner", "NativeApp"]) {
      const dir = join(root, "ios", app);
      await mkdir(dir, { recursive: true });
      await writeFile(join(dir, "Info.plist"),
        "<!--\n<key>NSAllowsArbitraryLoads</key><true/>\n-->\n" +
        "<dict><key>NSAllowsArbitraryLoads</key><true/></dict>\n");
    }
    await writeFile(join(root, "Settings.plist"),
      "<dict><key>API_SECRET</key><string>sk_live_" + "a".repeat(20) + "</string>" +
      "<key>API_TOKEN</key><string>${API_TOKEN}</string></dict>\n" +
      "<key>localhost</key><dict><key>NSExceptionAllowsInsecureHTTPLoads</key><true/></dict>\n" +
      "<key>example.com</key><dict><key>NSExceptionAllowsInsecureHTTPLoads</key><true/></dict>\n");
    const { findings } = await runNativeSast(root);
    expect(findings.filter((f) => f.ruleId === "ios-ats-disabled").map((f) => f.line).sort())
      .toEqual([3, 4, 4]);
    expect(findings.filter((f) => f.ruleId === "ios-secret-in-plist")).toHaveLength(1);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
