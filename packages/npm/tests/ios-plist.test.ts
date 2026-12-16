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
      "<dict>\n" +
      "<key>API_SECRET</key><string>A1b2C3d4E5f6G7h8I9j0</string>\n" +
      "<key>API_TOKEN</key><string>${API_TOKEN}</string>\n" +
      "<key>API_KEY</key><string>$(API_KEY)</string>\n" +
      "<key>PASSWORD</key><string>YOUR_PASSWORD_1234567890</string>\n" +
      "<key>API_KEY</key><string>abcdefghijklmnopqrst</string>\n" +
      "<key>API_KEY</key><string>12345678901234567890</string>\n" +
      "<key>DISPLAY_NAME</key><string>A1b2C3d4E5f6G7h8I9j0</string></dict>\n" +
      "<key>localhost</key><dict><key>NSExceptionAllowsInsecureHTTPLoads</key><true/></dict>\n" +
      "<key>example.com</key><dict><key>NSExceptionAllowsInsecureHTTPLoads</key><true/></dict>\n");
    const { findings } = await runNativeSast(root);
    expect(findings.filter((f) => f.ruleId === "ios-ats-disabled").map((f) => f.line).sort((a, b) => a - b))
      .toEqual([4, 4, 10]);
    expect(findings.filter((f) => f.ruleId === "ios-secret-in-plist").map((f) => f.line)).toEqual([2]);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
