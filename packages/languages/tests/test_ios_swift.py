from pathlib import Path

from argus_languages import scan_directory

SOURCE = """\
let a = kSecAttrAccessibleAlways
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
"""


def test_swift_storage_rules(tmp_path: Path) -> None:
    (tmp_path / "Storage.swift").write_text(SOURCE, encoding="utf8")
    (tmp_path / "NotSwift.js").write_text(SOURCE, encoding="utf8")

    assert sorted(
        (f.file, f.rule_id, f.line)
        for f in scan_directory(tmp_path).findings
        if f.rule_id in {"ios-keychain-always-accessible", "ios-token-in-userdefaults"}
    ) == [
        ("Storage.swift", "ios-keychain-always-accessible", 1),
        ("Storage.swift", "ios-keychain-always-accessible", 2),
        ("Storage.swift", "ios-token-in-userdefaults", 4),
        ("Storage.swift", "ios-token-in-userdefaults", 5),
        ("Storage.swift", "ios-token-in-userdefaults", 9),
    ]
