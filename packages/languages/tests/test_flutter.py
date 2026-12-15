from __future__ import annotations

from pathlib import Path

from argus_languages import scan_directory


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
    assert any(f.rule_id == "flutter-ios-arbitrary-loads" for f in result.findings)


def test_skips_generated_dart_files(tmp_path: Path) -> None:
    src = tmp_path / "lib" / "model.g.dart"
    src.parent.mkdir()
    src.write_text('const apiKey = "hardcoded-secret-key-12345";\n')
    result = scan_directory(tmp_path)
    assert not any(f.file.endswith("model.g.dart") for f in result.findings)
