import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { expect, test } from "vitest";
import { runNativeSast } from "../src/scanners/native-sast.js";

const source = `let a = kSecAttrAccessibleAlways
let b = kSecAttrAccessibleAlwaysThisDeviceOnly
let c = kSecAttrAccessibleAfterFirstUnlock
UserDefaults.standard.set(token, forKey: "authToken")
UserDefaults.standard.set(
    password,
    forKey: "password"
)
UserDefaults.standard.set(sessionID, forKey: "sessionID")
UserDefaults.standard.set("dark", forKey: "theme")
UserDefaults.standard.set(nil, forKey: "authToken")
let saved = UserDefaults.standard.string(forKey: "authToken")
`;

test("checks Swift Keychain accessibility and credential writes to UserDefaults", async () => {
  const root = await mkdtemp(join(tmpdir(), "argus-swift-"));
  try {
    await writeFile(join(root, "Storage.swift"), source);
    await writeFile(join(root, "NotSwift.js"), source);
    const { findings } = await runNativeSast(root);
    const ios = findings.filter(({ ruleId }) =>
      ruleId === "ios-keychain-always-accessible" || ruleId === "ios-token-in-userdefaults");
    expect(ios.map((f) => [basename(f.file ?? ""), f.ruleId, f.line, f.severity])).toEqual([
      ["Storage.swift", "ios-keychain-always-accessible", 1, "moderate"],
      ["Storage.swift", "ios-keychain-always-accessible", 2, "moderate"],
      ["Storage.swift", "ios-token-in-userdefaults", 4, "moderate"],
      ["Storage.swift", "ios-token-in-userdefaults", 5, "moderate"],
      ["Storage.swift", "ios-token-in-userdefaults", 9, "moderate"],
    ]);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
