"""False-positive controls: path context, severity downgrade and inline ignore comments."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from argus_languages.models import Severity

# Directory names whose code normally does not ship.
_TEST_DIRS = frozenset(
    {
        "test",
        "tests",
        "__tests__",
        "__mocks__",
        "molecule",  # Ansible's test scenarios
        "spec",
        "specs",
        "fixtures",
        "fixture",
        "testdata",
        "test-data",
        "test_data",
        "e2e",
        "cypress",
    }
)
_DOCS_DIRS = frozenset({"docs", "doc", "examples", "example", "samples", "sample", "demo", "demos"})

_TEST_FILE_RE = re.compile(
    r"(^test_.+\.py$|_test\.(py|go)$|\.(test|spec)\.[cm]?[jt]sx?$|"
    r"(Test|Tests|IT)\.(java|kt|cs)$|_spec\.rb$|Test\.php$)"
)
_GENERATED_FILE_RE = re.compile(r"\.(min|bundle|chunk)\.[cm]?js$")
# Third-party code copied into the repo. These folder names mean "someone else's library"
# wherever they appear.
_LIBRARY_DIRS = frozenset(
    {"bower_components", "jspm_packages", "web_modules", "third_party", "third-party"}
)
# Folders served to the browser as they are. Inside them, vendor/plugins/lib folders hold
# copied-in libraries (a bought admin theme keeps jQuery plugins in public/assets/vendors/).
# Outside them the same names can be the app's own code (app/Models/Vendors), so they only
# count under one of these.
_WEB_ASSET_DIRS = frozenset(
    {"public", "static", "assets", "wwwroot", "www", "htdocs", "public_html"}
)
_ASSET_LIBRARY_DIRS = frozenset({"vendor", "vendors", "plugins", "libs", "lib"})
# A folder that ships its own package manifest under a web-asset folder is a library copied in.
_LIBRARY_MANIFESTS = ("package.json", "bower.json", ".bower.json")


def _library_dirs(parts: tuple[str, ...]) -> bool:
    lowered = [part.lower() for part in parts]
    if _LIBRARY_DIRS.intersection(lowered):
        return True
    return any(
        part in _ASSET_LIBRARY_DIRS and _WEB_ASSET_DIRS.intersection(lowered[:index])
        for index, part in enumerate(lowered)
    )


def in_vendored_library(root: Path, relative: str, cache: dict[str, bool]) -> bool:
    """True when ``relative`` sits in a library folder copied into a web-asset folder: a
    folder below ``public/``, ``static/``, ``assets/`` ... that has its own package.json or
    bower.json. ``cache`` maps checked folders to the answer, so each folder is read once."""
    parts = PurePosixPath(relative).parts[:-1]
    lowered = [part.lower() for part in parts]
    for index in range(1, len(parts)):
        if not _WEB_ASSET_DIRS.intersection(lowered[:index]):
            continue
        folder = "/".join(parts[: index + 1])
        if folder not in cache:
            directory = root / folder
            cache[folder] = any((directory / name).is_file() for name in _LIBRARY_MANIFESTS)
        if cache[folder]:
            return True
    return False


def path_context(relative: str) -> str:
    """Return "test", "docs", "generated" or "" for a scan-root-relative POSIX path.

    "generated" covers minified/bundled JS and folders of third-party libraries copied into
    the repo (``bower_components/``, ``public/assets/vendors/`` ...)."""
    path = PurePosixPath(relative)
    name = path.name
    dirs = {part.lower() for part in path.parts[:-1]}
    # Library code first: a vendored library's own tests are still the library's.
    if _library_dirs(path.parts[:-1]):
        return "generated"
    if dirs & _TEST_DIRS or _TEST_FILE_RE.search(name):
        return "test"
    if _GENERATED_FILE_RE.search(name):
        return "generated"
    if dirs & _DOCS_DIRS:
        return "docs"
    return ""


_DOWNGRADE = {
    Severity.CRITICAL: Severity.HIGH,
    Severity.HIGH: Severity.MEDIUM,
    Severity.MEDIUM: Severity.LOW,
    Severity.MODERATE: Severity.LOW,
    Severity.LOW: Severity.INFO,
    Severity.INFO: Severity.INFO,
}


def downgrade(severity: Severity) -> Severity:
    return _DOWNGRADE.get(severity, severity)


# argus-ignore[rule-a, rule-b]: reason     (only those rules)
# argus-ignore: reason                     (every rule on the line)
_IGNORE_RE = re.compile(r"argus-ignore(?:\[(?P<rules>[^\]]*)\])?(?P<rest>.*)$")
_COMMENT_CLOSERS = ("*/", "-->", "--}}", "%>", "#>")


@dataclass(frozen=True)
class IgnoreMarker:
    rules: frozenset[str] | None  # None means every rule
    reason: str

    def covers(self, rule_id: str) -> bool:
        return self.rules is None or rule_id in self.rules


def parse_ignore(line: str) -> IgnoreMarker | None:
    """Parse an `argus-ignore` comment on this line, if any."""
    if "argus-ignore" not in line:
        return None
    match = _IGNORE_RE.search(line)
    if match is None:
        return None
    rules = None
    if match.group("rules") is not None:
        names = {r.strip() for r in match.group("rules").split(",") if r.strip()}
        rules = frozenset(names) if names else None
    rest = match.group("rest").strip()
    reason = ""
    if rest.startswith(":"):
        reason = rest[1:].strip()
        for closer in _COMMENT_CLOSERS:
            if reason.endswith(closer):
                reason = reason[: -len(closer)].rstrip()
    return IgnoreMarker(rules=rules, reason=reason)
