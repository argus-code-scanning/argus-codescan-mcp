"""CISA Known Exploited Vulnerabilities: matching findings are raised and labelled."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from argus.models import Finding, ScanResult, ScanType, Severity
from argus.tools import kev

CATALOG = {
    "vulnerabilities": [
        {
            "cveID": "CVE-2026-129245",
            "vulnerabilityName": "GeoServer Remote Command Execution",
            "dateAdded": "2026-12-10",
            "dueDate": "2026-12-31",
            "knownRansomwareCampaignUse": "Known",
        },
        {"cveID": "not-a-cve"},
    ]
}


def _result(*findings: Finding) -> ScanResult:
    return ScanResult(tool="osv-deps", scan_type=ScanType.SCA, target=".", findings=list(findings))


def _finding(**kwargs: object) -> Finding:
    base: dict[str, object] = {
        "title": "org.geoserver:gs-main@3.0.1: remote command execution",
        "severity": Severity.HIGH,
        "scan_type": ScanType.SCA,
        "tool": "osv-deps",
    }
    base.update(kwargs)
    return Finding(**base)  # type: ignore[arg-type]


def test_parse_catalog_keeps_valid_cves() -> None:
    catalog = kev.parse_catalog(CATALOG)
    assert list(catalog) == ["CVE-2026-129245"]
    assert catalog["CVE-2026-129245"]["ransomware"] == "Known"
    assert kev.parse_catalog("junk") == {}


def test_finding_cves_reads_every_field() -> None:
    finding = _finding(
        cve="CVE-2026-1111, cve-2026-2222",
        description="Also CVE-2026-1111 and CVE-2026-33333.",
        references=["https://nvd.nist.gov/vuln/detail/CVE-2026-44444"],
    )
    assert kev.finding_cves(finding) == [
        "CVE-2026-1111",
        "CVE-2026-2222",
        "CVE-2026-33333",
        "CVE-2026-44444",
    ]


def test_apply_catalog_marks_only_listed_cves() -> None:
    hit = _finding(cve="CVE-2026-129245, CVE-2026-9999", description="Upgrade to 3.0.2.")
    miss = _finding(cve="CVE-2026-9999", title="other")
    results = [_result(hit, miss)]

    assert kev.apply_catalog(results, kev.parse_catalog(CATALOG)) == 1
    assert hit.severity is Severity.CRITICAL
    assert hit.title.startswith("Actively exploited: org.geoserver")
    assert hit.known_exploited == ["CVE-2026-129245"]
    assert "used in ransomware campaigns" in hit.description
    assert hit.description.startswith("Upgrade to 3.0.2.")
    assert kev.KEV_PAGE in hit.references
    assert hit.to_dict()["known_exploited"] == ["CVE-2026-129245"]
    assert miss.severity is Severity.HIGH and not miss.known_exploited

    # Running twice changes nothing.
    assert kev.apply_catalog(results, kev.parse_catalog(CATALOG)) == 0
    assert hit.title.count("Actively exploited") == 1


def test_no_cves_means_no_catalog_load(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail() -> dict[str, dict[str, str]]:
        raise AssertionError("catalog should not load")

    monkeypatch.setattr(kev, "load_catalog", fail)
    assert kev.mark_known_exploited([_result(_finding(title="Hardcoded secret"))]) == 0


def test_uses_cache_without_network(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARGUS_CACHE_DIR", str(tmp_path))
    monkeypatch.setenv("ARGUS_NO_NETWORK", "1")
    (tmp_path / "kev.json").write_text(json.dumps(kev.parse_catalog(CATALOG)))
    finding = _finding(cve="CVE-2026-129245")
    assert kev.mark_known_exploited([_result(finding)]) == 1
    assert finding.severity is Severity.CRITICAL


def test_no_cache_and_no_network_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ARGUS_CACHE_DIR", str(tmp_path))
    monkeypatch.setenv("ARGUS_NO_NETWORK", "1")
    finding = _finding(cve="CVE-2026-129245")
    assert kev.mark_known_exploited([_result(finding)]) == 0
    assert finding.severity is Severity.HIGH


def test_download_refreshes_stale_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARGUS_CACHE_DIR", str(tmp_path))
    monkeypatch.delenv("ARGUS_NO_NETWORK", raising=False)
    monkeypatch.setattr(kev, "_download", lambda: json.dumps(CATALOG).encode())
    assert "CVE-2026-129245" in kev.load_catalog()
    assert json.loads((tmp_path / "kev.json").read_text())["CVE-2026-129245"]


def test_opt_out(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARGUS_NO_KEV", "1")
    finding = _finding(cve="CVE-2026-129245")
    assert kev.mark_known_exploited([_result(finding)]) == 0
