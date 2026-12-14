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
    const result = await runNativeSast(root);
    expect(result.findings.map((finding) => finding.ruleId)).not.toContain("android-debuggable");
  });
});
