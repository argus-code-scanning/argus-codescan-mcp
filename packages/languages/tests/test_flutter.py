from __future__ import annotations

import re
from pathlib import Path

from argus_languages import scan_directory
from argus_languages.rules_loader import LoadedRule
from argus_languages.scanner import scan_path


def test_finds_dart_cleartext_http(tmp_path: Path) -> None:
    src = tmp_path / "lib" / "api.dart"
    src.parent.mkdir()
    src.write_text('final url = "http://api.example.com/v1/users";\n')
    result = scan_directory(tmp_path)
    assert any(f.rule_id == "dart-cleartext-http" for f in result.findings)


def test_finds_dart_weak_hash(tmp_path: Path) -> None:
    src = tmp_path / "lib" / "crypto.dart"
    src.parent.mkdir()
    src.write_text("import 'package:crypto/crypto.dart';\nfinal d = md5.convert(bytes);\n")
    result = scan_directory(tmp_path)
    assert any(f.rule_id == "dart-weak-hash" for f in result.findings)


def test_finds_flutter_android_debuggable(tmp_path: Path) -> None:
    manifest = tmp_path / "android" / "app" / "src" / "main" / "AndroidManifest.xml"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
        '  <application android:debuggable="true" android:label="app"></application>\n'
        '</manifest>\n'
    )
    result = scan_directory(tmp_path)
    assert any(f.rule_id == "android-debuggable" for f in result.findings)


def test_android_debuggable_only_matches_application_attribute(tmp_path: Path) -> None:
    manifest = tmp_path / "android" / "app" / "src" / "main" / "AndroidManifest.xml"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
        '  <!-- <application android:debuggable="true"/> -->\n'
        '  <activity android:debuggable="true"/>\n'
        '  <application android:debuggable="false"/>\n'
        '</manifest>\n'
    )
    assert not any(f.rule_id == "android-debuggable" for f in scan_directory(tmp_path).findings)


def test_skips_debug_source_manifest(tmp_path: Path) -> None:
    manifest = tmp_path / "android" / "app" / "src" / "debug" / "AndroidManifest.xml"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        '<application android:debuggable="true"/></manifest>'
    )
    result = scan_directory(tmp_path)
    assert not any(f.rule_id == "android-debuggable" for f in result.findings)


def test_android_debuggable_in_docs_is_downgraded_with_fix_guidance(tmp_path: Path) -> None:
    manifest = tmp_path / "docs" / "AndroidManifest.xml"
    manifest.parent.mkdir()
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
        '<application android:debuggable="true"/>\n</manifest>'
    )
    finding = next(
        f for f in scan_directory(tmp_path).findings if f.rule_id == "android-debuggable"
    )
    assert finding.severity.value == "medium"
    assert finding.context == "docs"
    assert finding.fix_guidance == (
        "Remove android:debuggable or set it to false in the main/release manifest."
    )


def test_finds_flutter_ios_ats_disabled(tmp_path: Path) -> None:
    plist = tmp_path / "ios" / "Runner" / "Info.plist"
    plist.parent.mkdir(parents=True)
    plist.write_text(
        "<dict><key>NSAllowsArbitraryLoads</key><true/></dict>\n"
    )
    result = scan_directory(tmp_path)
    assert any(f.rule_id == "ios-ats-disabled" for f in result.findings)


def test_skips_generated_dart_files(tmp_path: Path) -> None:
    src = tmp_path / "lib" / "model.g.dart"
    src.parent.mkdir()
    src.write_text('const apiKey = "hardcoded-secret-key-12345";\n')
    result = scan_directory(tmp_path)
    assert not any(f.file.endswith("model.g.dart") for f in result.findings)


def test_ios_plist_layouts_and_controls(tmp_path: Path) -> None:
    for app in ("Runner", "NativeApp"):
        plist = tmp_path / "ios" / app / "Info.plist"
        plist.parent.mkdir(parents=True)
        plist.write_text(
            "<!--\n<key>NSAllowsArbitraryLoads</key><true/>\n-->\n"
            "<dict><key>NSAllowsArbitraryLoads</key><true/></dict>\n"
        )
    (tmp_path / "Settings.plist").write_text(
        "<dict>\n"
        "<key>API_SECRET</key><string>A1b2C3d4E5f6G7h8I9j0</string>\n"
        "<key>API_TOKEN</key><string>${API_TOKEN}</string>\n"
        "<key>API_KEY</key><string>$(API_KEY)</string>\n"
        "<key>PASSWORD</key><string>YOUR_PASSWORD_1234567890</string>\n"
        "<key>API_KEY</key><string>abcdefghijklmnopqrst</string>\n"
        "<key>API_KEY</key><string>12345678901234567890</string>\n"
        "<key>DISPLAY_NAME</key><string>A1b2C3d4E5f6G7h8I9j0</string></dict>\n"
        "<key>localhost</key><dict>"
        "<key>NSExceptionAllowsInsecureHTTPLoads</key><true/></dict>\n"
        "<key>example.com</key><dict>"
        "<key>NSExceptionAllowsInsecureHTTPLoads</key><true/></dict>\n"
    )
    findings = scan_directory(tmp_path).findings
    assert sorted(f.line for f in findings if f.rule_id == "ios-ats-disabled") == [4, 4, 10]
    assert [f.line for f in findings if f.rule_id == "ios-secret-in-plist"] == [2]

def test_plist_does_not_run_generic_source_rules(tmp_path: Path) -> None:
    rule = LoadedRule(
        id="fixture-source", title="Test marker", severity="moderate",
        pattern=re.compile("fixtureMarker"),
    )
    (tmp_path / "Settings.plist").write_text("<string>fixtureMarker</string>\n")
    (tmp_path / "source.js").write_text("fixtureMarker();\n")
    findings = scan_path(tmp_path, rules=[rule]).findings
    assert [f.file for f in findings] == ["source.js"]
