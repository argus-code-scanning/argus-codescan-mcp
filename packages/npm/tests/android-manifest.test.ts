import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { runNativeSast } from "../src/scanners/native-sast.js";

let root: string;
beforeEach(async () => { root = await mkdtemp(join(tmpdir(), "argus-android-")); });
afterEach(async () => { await rm(root, { recursive: true, force: true }); });

describe("Android manifest debuggable check", () => {
  it("finds a debuggable main manifest for Android projects", async () => {
    const file = join(root, "android", "app", "src", "main", "AndroidManifest.xml");
    await mkdir(join(root, "android", "app", "src", "main"), { recursive: true });
    await writeFile(file, '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:debuggable="true"/></manifest>');
    const result = await runNativeSast(root);
    expect(result.findings.map((finding) => finding.ruleId)).toContain("android-debuggable");
  });

  it("ignores comments, non-application attributes, and debug-only manifests", async () => {
    const main = join(root, "android", "app", "src", "main", "AndroidManifest.xml");
    const debug = join(root, "android", "app", "src", "debug", "AndroidManifest.xml");
    await mkdir(join(root, "android", "app", "src", "main"), { recursive: true });
    await mkdir(join(root, "android", "app", "src", "debug"), { recursive: true });
    await writeFile(main, '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><!-- <application android:debuggable="true"/> --><activity android:debuggable="true"/><application android:debuggable="false"/></manifest>');
    await writeFile(debug, '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:debuggable="true"/></manifest>');
    const debugGo = join(root, "src", "debug", "run.go");
    await mkdir(join(root, "src", "debug"), { recursive: true });
    await writeFile(debugGo, 'package main\nfunc main() { eval("still scanned") }\n');
    const result = await runNativeSast(root);
    expect(result.findings.map((finding) => finding.ruleId)).not.toContain("android-debuggable");
    expect(result.findings.map((finding) => finding.ruleId)).toContain("injection-eval");
  });

  it("preserves line numbers and uses the same fix/severity in docs", async () => {
    const file = join(root, "docs", "AndroidManifest.xml");
    await mkdir(join(root, "docs"), { recursive: true });
    await writeFile(file, '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n<!-- multi-line\ncomment -->\n<application android:debuggable="true"/>\n</manifest>\n');
    const result = await runNativeSast(root);
    const finding = result.findings.find((item) => item.ruleId === "android-debuggable");
    expect(finding?.line).toBe(4);
    expect(finding?.severity).toBe("moderate");
    expect(finding?.fix).toBe("Remove android:debuggable or set it to false in the main/release manifest.");
  });
});
