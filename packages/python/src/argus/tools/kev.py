"""Mark findings whose CVE is being exploited in the wild (CISA KEV catalog).

CISA's Known Exploited Vulnerabilities catalog lists CVEs with confirmed attacks. A finding
for one of them (a vulnerable dependency, image package or tool) is raised to critical, its
title starts with "Actively exploited", and ``known_exploited`` lists the matching CVEs.

The catalog is downloaded only when a scan has a finding with a CVE, cached under
``~/.cache/argus/kev.json`` (``ARGUS_CACHE_DIR``) and refreshed after 24 hours
(``ARGUS_KEV_MAX_AGE_HOURS``). Nothing from the scanned project is sent: the whole catalog is
downloaded and matched locally. With ``--no-network`` / ``ARGUS_NO_NETWORK`` only the cache
is used. Set ``ARGUS_NO_KEV=1`` to turn the check off.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from argus.models import Finding, ScanResult, Severity

logger = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_PAGE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
_MAX_DOWNLOAD = 32 * 1024 * 1024
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_PREFIX = "Actively exploited: "


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes"}


def _cache_path() -> Path:
    base = os.environ.get("ARGUS_CACHE_DIR")
    root = Path(base) if base else Path.home() / ".cache" / "argus"
    return root / "kev.json"


def parse_catalog(data: Any) -> dict[str, dict[str, str]]:
    """CVE id -> the catalog fields a finding needs."""
    entries: dict[str, dict[str, str]] = {}
    if not isinstance(data, dict):
        return entries
    for item in data.get("vulnerabilities") or []:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cveID", "")).strip().upper()
        if not _CVE.fullmatch(cve):
            continue
        entries[cve] = {
            "name": str(item.get("vulnerabilityName", "")),
            "date_added": str(item.get("dateAdded", "")),
            "due_date": str(item.get("dueDate", "")),
            "ransomware": str(item.get("knownRansomwareCampaignUse", "")),
        }
    return entries


def _download() -> bytes:
    request = urllib.request.Request(KEV_URL, headers={"User-Agent": "argus-scan"})
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 (fixed https URL)
        data = response.read(_MAX_DOWNLOAD + 1)
    if len(data) > _MAX_DOWNLOAD:
        raise ValueError("catalog larger than the download limit")
    return data


def load_catalog() -> dict[str, dict[str, str]]:
    """The catalog from cache, refreshed when stale. Failures return what the cache has."""
    path = _cache_path()
    max_age = float(os.environ.get("ARGUS_KEV_MAX_AGE_HOURS", "24")) * 3600
    fresh = path.is_file() and time.time() - path.stat().st_mtime < max_age
    if not fresh and not _flag("ARGUS_NO_NETWORK"):
        try:
            raw = _download()
            catalog = parse_catalog(json.loads(raw))
            if catalog:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(catalog), encoding="utf-8")
                return catalog
        except (OSError, ValueError, urllib.error.URLError) as exc:
            logger.warning("CISA KEV download failed (%s); using the cache if present", exc)
    if not path.is_file():
        return {}
    try:
        cached = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return cached if isinstance(cached, dict) else {}


def finding_cves(finding: Finding) -> list[str]:
    """Every CVE id a finding names, in order, without duplicates."""
    text = " ".join([finding.cve, finding.title, finding.description, *finding.references])
    seen: dict[str, None] = {}
    for match in _CVE.findall(text):
        seen.setdefault(match.upper(), None)
    return list(seen)


def _describe(cves: list[str], catalog: dict[str, dict[str, str]]) -> str:
    lines = ["Listed in CISA's Known Exploited Vulnerabilities catalog (attacks seen in the wild):"]
    for cve in cves:
        entry = catalog[cve]
        details = [f"added {entry['date_added']}"] if entry.get("date_added") else []
        if entry.get("ransomware", "").lower() == "known":
            details.append("used in ransomware campaigns")
        suffix = f" ({', '.join(details)})" if details else ""
        lines.append(f"- {cve}: {entry.get('name') or 'see the catalog'}{suffix}")
    lines.append("Fix this before other findings.")
    return "\n".join(lines)


def apply_catalog(results: list[ScanResult], catalog: dict[str, dict[str, str]]) -> int:
    """Mark matching findings in place; return how many were marked."""
    marked = 0
    for result in results:
        for finding in result.findings:
            hits = [cve for cve in finding_cves(finding) if cve in catalog]
            if not hits or finding.known_exploited:
                continue
            finding.known_exploited = hits
            finding.severity = Severity.CRITICAL
            if not finding.title.startswith(_PREFIX):
                finding.title = _PREFIX + finding.title
            note = _describe(hits, catalog)
            finding.description = (
                f"{finding.description}\n\n{note}" if finding.description else note
            )
            if KEV_PAGE not in finding.references:
                finding.references.append(KEV_PAGE)
            marked += 1
    return marked


def mark_known_exploited(results: list[ScanResult]) -> int:
    """Raise findings whose CVE is in CISA KEV. Loads the catalog only if a finding has a CVE."""
    if _flag("ARGUS_NO_KEV"):
        return 0
    if not any(finding_cves(f) for r in results for f in r.findings):
        return 0
    catalog = load_catalog()
    return apply_catalog(results, catalog) if catalog else 0
