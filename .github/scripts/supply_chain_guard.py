#!/usr/bin/env python3
"""Supply-chain guard for pull requests.

Runs from main's copy of this file (supply-chain-guard.yml uses pull_request_target) and
reads the pull request's checkout as plain data. It never installs, imports or runs code
from the pull request, so a pull request can't switch the guard off by editing it.

Fails the check when a pull request:
  - adds an npm install-time script (preinstall, install, postinstall, prepare, ...),
  - adds setup.py / setup.cfg or a hatch build hook (code that runs on pip install),
  - pulls a dependency from git, a URL or a local path instead of the registry,
  - adds a binary file (other than images and fonts),
  - hides code with Unicode direction overrides (Trojan Source) or a long encoded blob,
  - adds code that Argus's malware rules flag (download-and-run, eval of decoded data,
    reverse shells, credential theft, ...).

Lists, without failing, every change to files that control what CI runs or what gets
published (workflows, package manifests, lockfiles, Dockerfiles, build scripts), so the
reviewer knows to read those lines closely.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

# npm runs these on `npm install` / `npm ci` in a consumer's project or on `npm pack`.
NPM_INSTALL_HOOKS = frozenset(
    {
        "preinstall", "install", "postinstall",
        "prepare", "preprepare", "postprepare",
        "prepack", "postpack",
        "preuninstall", "uninstall", "postuninstall",
        "dependencies",
    }
)  # fmt: skip

# Binary files that are fine to add (images, fonts). Everything else binary fails.
SAFE_BINARY_SUFFIXES = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".avif", ".woff", ".woff2", ".ttf"}
)

# Files that decide what CI runs or what gets published: listed for the reviewer.
SENSITIVE = (
    re.compile(r"^\.github/"),
    re.compile(r"(^|/)package\.json$"),
    re.compile(r"(^|/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$"),
    re.compile(r"(^|/)(pyproject\.toml|setup\.py|setup\.cfg|uv\.lock|requirements[^/]*\.txt)$"),
    re.compile(r"(^|/)(Dockerfile[^/]*|docker-compose[^/]*\.ya?ml|\.dockerignore)$"),
    re.compile(r"(^|/)(\.npmrc|\.npmignore|\.vscodeignore|MANIFEST\.in)$"),
    re.compile(r"^action\.ya?ml$"),
    re.compile(r"(^|/)scripts/"),
    re.compile(r"\.(sh|bash|ps1|bat|cmd)$"),
    re.compile(r"^\.argus\.ya?ml$"),
    re.compile(r"(^|/)go\.(mod|sum)$"),
)

# Not passed to the malware scan: rule packs and generated rule code describe attacks on
# purpose (the same files .argus.yml excludes), and the PR's .argus.yml must not be able
# to switch rules off for its own scan.
MALWARE_SCAN_SKIP = (
    re.compile(r"^packages/languages/src/argus_languages/bundled_rules/"),
    re.compile(r"^packages/npm/src/scanners/shared-rules\.generated\.ts$"),
    re.compile(r"(^|/)\.argus\.ya?ml$"),
)

CODE_SUFFIXES = frozenset(
    {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".ps1", ".go",
     ".rb", ".php", ".java", ".kt", ".rs", ".cs", ".yml", ".yaml", ".toml", ".json"}
)  # fmt: skip
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|fixtures|testdata|spec)/")

# Trojan Source (CVE-2021-42574): text that displays differently from how it runs.
BIDI_CONTROLS = re.compile("[‪-‮⁦-⁩]")
# A long unbroken base64 / hex run in code is how payloads are usually smuggled in.
ENCODED_BLOB = re.compile(r"[A-Za-z0-9+/]{400,}={0,2}|(?:\\x[0-9a-fA-F]{2}){100,}")
NON_REGISTRY_SPEC = re.compile(
    r"^(git\+|git:|github:|gitlab:|bitbucket:|https?:|file:|link:)", re.I
)
PEP508_URL = re.compile(r"@\s*(git\+|https?:|file:)", re.I)
NPM_REGISTRY = "https://registry.npmjs.org/"


@dataclass
class Report:
    failures: list[tuple[str, str]] = field(default_factory=list)
    suspicious: list[tuple[str, str]] = field(default_factory=list)
    warnings: list[tuple[str, str]] = field(default_factory=list)
    sensitive: list[str] = field(default_factory=list)

    def fail(self, path: str, msg: str) -> None:
        self.failures.append((path, msg))

    def warn(self, path: str, msg: str) -> None:
        self.warnings.append((path, msg))


def git(repo: Path, *args: str) -> str:
    # --no-ext-diff / --no-textconv: never run a diff driver named by the PR's .gitattributes.
    proc = subprocess.run(
        ["git", "-c", "core.quotepath=false", *args],
        cwd=repo,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return proc.stdout


def changed_files(repo: Path, base: str, head: str) -> tuple[list[str], set[str], set[str]]:
    """Return (added or modified paths, paths that are binary, newly added paths)."""
    rng = f"{base}...{head}"
    status = git(repo, "diff", "--no-ext-diff", "--no-textconv", "--name-status", "-z",
                 "--no-renames", "--diff-filter=AM", rng)  # fmt: skip
    parts = [p for p in status.split("\0") if p]
    paths, added = [], set()
    for kind, path in zip(parts[0::2], parts[1::2], strict=True):
        paths.append(path)
        if kind == "A":
            added.add(path)
    numstat = git(repo, "diff", "--no-ext-diff", "--no-textconv", "--numstat", "-z",
                  "--no-renames", "--diff-filter=AM", rng)  # fmt: skip
    binary = set()
    for entry in numstat.split("\0"):
        cols = entry.split("\t")
        if len(cols) == 3 and cols[0] == "-" and cols[1] == "-":
            binary.add(cols[2])
    return paths, binary, added


def added_lines(repo: Path, base: str, head: str, path: str) -> list[tuple[int, str]]:
    diff = git(repo, "diff", "--no-ext-diff", "--no-textconv", "-U0", f"{base}...{head}",
               "--", path)  # fmt: skip
    out, line_no = [], 0
    for raw in diff.splitlines():
        if raw.startswith("@@"):
            m = re.search(r"\+(\d+)", raw)
            line_no = int(m.group(1)) if m else 0
        elif raw.startswith("+") and not raw.startswith("+++"):
            out.append((line_no, raw[1:]))
            line_no += 1
    return out


def check_package_json(path: str, text: str, report: Report) -> None:
    try:
        data = json.loads(text)
    except ValueError:
        report.fail(path, "package.json is not valid JSON")
        return
    hooks = sorted(NPM_INSTALL_HOOKS & set((data.get("scripts") or {}).keys()))
    for hook in hooks:
        report.fail(path, f'npm install-time script "{hook}" runs code on every install')
    for section in ("dependencies", "devDependencies", "optionalDependencies",
                    "peerDependencies", "bundleDependencies", "overrides"):  # fmt: skip
        deps = data.get(section) or {}
        if isinstance(deps, dict):
            for name, spec in deps.items():
                if isinstance(spec, str) and NON_REGISTRY_SPEC.match(spec.strip()):
                    report.fail(path, f'{section}: "{name}" comes from "{spec}", not npm')


def check_lockfile(path: str, text: str, report: Report) -> None:
    try:
        data = json.loads(text)
    except ValueError:
        report.fail(path, "lockfile is not valid JSON")
        return
    for key, pkg in (data.get("packages") or {}).items():
        resolved = pkg.get("resolved") if isinstance(pkg, dict) else None
        if resolved and not resolved.startswith(NPM_REGISTRY) and not pkg.get("link"):
            report.fail(path, f'"{key or "root"}" resolves to {resolved}, not the npm registry')


def check_pyproject(path: str, text: str, report: Report) -> None:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        report.fail(path, "pyproject.toml is not valid TOML")
        return
    backend = (data.get("build-system") or {}).get("build-backend", "")
    if backend and backend != "hatchling.build":
        report.fail(path, f'build backend changed to "{backend}" (expected hatchling.build)')
    hatch = (data.get("tool") or {}).get("hatch") or {}
    if (hatch.get("build") or {}).get("hooks") or (hatch.get("metadata") or {}).get("hooks"):
        report.fail(path, "hatch build/metadata hook: runs code on pip install")
    for target in ((hatch.get("build") or {}).get("targets") or {}).values():
        if isinstance(target, dict) and target.get("hooks"):
            report.fail(path, "hatch build-target hook: runs code on pip install")
    project = data.get("project") or {}
    deps = list(project.get("dependencies") or [])
    for extra in (project.get("optional-dependencies") or {}).values():
        deps.extend(extra)
    for dep in deps:
        if isinstance(dep, str) and PEP508_URL.search(dep):
            report.fail(path, f'dependency "{dep}" comes from a URL, not PyPI')


def check_text(path: str, new: list[tuple[int, str]], report: Report) -> None:
    suffix = PurePosixPath(path).suffix.lower()
    is_test = bool(TEST_PATH.search(path))
    for line_no, line in new:
        if BIDI_CONTROLS.search(line):
            report.fail(f"{path}:{line_no}", "Unicode direction override (Trojan Source)")
        if suffix in CODE_SUFFIXES and not path.endswith(".lock") and ENCODED_BLOB.search(line):
            msg = "long encoded blob (base64/hex) in an added line"
            (report.warn if is_test else report.fail)(f"{path}:{line_no}", msg)


def run_malware_scan(
    repo: Path, new_lines: dict[str, set[int]], argus: str, report: Report
) -> None:
    """Scan the changed files, but judge only the lines this pull request adds."""
    to_scan = [p for p in new_lines if not any(r.search(p) for r in MALWARE_SCAN_SKIP)]
    if not to_scan:
        return
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "pr"
        for p in to_scan:
            src = repo / p
            if src.is_file() and not src.is_symlink():
                dest = root / p
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dest)
        if not root.exists():
            return
        proc = subprocess.run(
            [argus, "scan", "malware", str(root), "--format", "json", "--fail-on", "never"],
            cwd=tmp,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        try:
            data = json.loads(proc.stdout)
        except ValueError:
            report.fail("(malware scan)", f"argus did not return JSON: {proc.stderr[-400:]}")
            return
    for result in data.get("results") or []:
        for f in result.get("findings") or []:
            file, line = str(f.get("file") or ""), int(f.get("line") or 1)
            if line not in new_lines.get(file, set()):
                continue  # already on main: not this pull request's doing
            where = f"{file}:{line}"
            severity, confidence = f.get("severity"), f.get("confidence")
            msg = f"{f.get('rule_id')} ({severity}): {f.get('title') or ''}".strip()
            in_tests = f.get("context") in {"test", "docs"} or TEST_PATH.search(file)
            if in_tests:
                report.warn(where, msg)
            elif severity == "critical" or (severity == "high" and confidence == "high"):
                report.fail(where, msg)
            elif severity == "high":
                report.suspicious.append((where, msg))
            else:
                report.warn(where, msg)


def write_summary(report: Report, out: Path | None) -> None:
    lines = ["## Supply-chain guard", ""]
    if report.failures:
        lines += [f"**{len(report.failures)} problem(s) block this pull request:**", ""]
        lines += [f"- `{p}`: {m}" for p, m in report.failures]
        lines.append("")
    else:
        lines += ["No blocking problems found.", ""]
    if report.suspicious:
        lines += ["**Check these by hand** (looks like malware, but often a false alarm):", ""]
        lines += [f"- `{p}`: {m}" for p, m in report.suspicious]
        lines.append("")
    if report.sensitive:
        lines += ["**Read these closely** (they control what CI runs or what gets published):", ""]
        lines += [f"- `{p}`" for p in report.sensitive]
        lines.append("")
    if report.warnings:
        lines += ["**Worth a look** (test files or lower-severity matches):", ""]
        lines += [f"- `{p}`: {m}" for p, m in report.warnings]
        lines.append("")
    text = "\n".join(lines)
    print(text)
    if out:
        with out.open("a", encoding="utf-8") as fh:
            fh.write(text + "\n")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", required=True, type=Path, help="checkout of the pull request")
    ap.add_argument("--base", required=True, help="base commit SHA")
    ap.add_argument("--head", required=True, help="head commit SHA")
    ap.add_argument("--argus", default="argus", help="argus executable from a released build")
    ap.add_argument("--no-malware-scan", action="store_true")
    args = ap.parse_args()

    repo = args.repo.resolve()
    report = Report()
    paths, binary, added = changed_files(repo, args.base, args.head)
    new_lines: dict[str, set[int]] = {}

    for path in paths:
        if any(r.search(path) for r in SENSITIVE):
            report.sensitive.append(path)
        full = repo / path
        if full.is_symlink():
            report.fail(path, "symlink added or changed")
            continue
        if path in binary:
            if PurePosixPath(path).suffix.lower() not in SAFE_BINARY_SUFFIXES:
                report.fail(path, "binary file (only images and fonts may be binary)")
            continue
        if not full.is_file():
            continue
        name = PurePosixPath(path).name
        if name in {"setup.py", "setup.cfg"}:
            report.fail(path, f"{name} runs code on pip install; this repo builds with hatchling")
        text = full.read_text(encoding="utf-8", errors="replace")
        if name == "package.json":
            check_package_json(path, text, report)
        elif name in {"package-lock.json", "npm-shrinkwrap.json"}:
            check_lockfile(path, text, report)
        elif name == "pyproject.toml":
            check_pyproject(path, text, report)
        if path in added and os.access(full, os.X_OK) and not path.endswith((".sh", ".py")):
            report.warn(path, "new executable file")
        new = added_lines(repo, args.base, args.head, path)
        new_lines[path] = {n for n, _ in new}
        check_text(path, new, report)

    if not args.no_malware_scan:
        run_malware_scan(repo, new_lines, args.argus, report)

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    write_summary(report, Path(summary) if summary else None)
    for path, msg in report.failures:
        file, _, line = path.partition(":")
        print(f"::error file={file},line={line or 1}::{msg}")
    return 1 if report.failures else 0


if __name__ == "__main__":
    sys.exit(main())
