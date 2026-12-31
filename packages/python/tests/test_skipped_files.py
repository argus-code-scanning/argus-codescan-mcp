"""Skipped files in the CLI, MCP and review output of argus-scan (#420)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from argus.cli import main
from argus.git_files import list_changed_files
from argus.models import ScanResult, ScanType
from argus.policy import PolicyConfig, apply_policy
from argus.pr_scan import merge_results_by_tool, rebase_finding_paths
from argus.redaction import sanitize_report
from argus.tools.malware import run_malware_scan
from argus.tools.pii import _MAX_FILE, run_pii_scan
from argus.tools.review import run_review

NOTE = "Skipped 1 path (not scanned by the built-in scanners): locked.py (unreadable)"


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A clean file and one that cannot be read."""
    root = tmp_path / "project"
    root.mkdir()
    (root / "ok.py").write_text("x = 1\n")
    (root / "locked.py").write_text("eval(user)\n")
    _deny_read(monkeypatch, "locked.py")
    return root


def _deny_read(monkeypatch: pytest.MonkeyPatch, name: str, after: int = 0) -> None:
    original = Path.read_text
    calls = {"n": 0}

    def read_text(self: Path, *args, **kwargs):
        if self.name == name:
            calls["n"] += 1
            if calls["n"] > after:
                raise PermissionError(13, "Permission denied", str(self))
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read_text)


def _symlink(link: Path, target: Path, *, directory: bool = False) -> None:
    try:
        link.symlink_to(target, target_is_directory=directory)
    except OSError:
        pytest.skip("symlinks are not available")


def _git(repo: Path, *args: str) -> None:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run(["git", *identity, *args], cwd=repo, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    (root / "tracked.py").write_text("x = 1\n")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "fixture")
    return root


def _reasons(metadata: dict) -> dict[str, str]:
    return {item["path"]: item["reason"] for item in metadata.get("skipped_files", [])}


# ── CLI and MCP output ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "options", [["-f", "table"], ["-f", "markdown"], ["-f", "table", "--group-by", "rule"]]
)
def test_text_output_ends_with_the_skipped_line(project: Path, capsys, options: list[str]) -> None:
    assert main(["scan", "ml", str(project), *options, "--fail-on", "low"]) == 0
    assert capsys.readouterr().out.rstrip().endswith(NOTE)


def test_launch_check_names_the_skipped_file(project: Path, capsys) -> None:
    main(["scan", "vibe", str(project), "-f", "markdown"])
    assert capsys.readouterr().out.rstrip().endswith(NOTE)


def test_json_output(project: Path, capsys) -> None:
    assert main(["scan", "ml", str(project), "-f", "json"]) == 0
    (result,) = json.loads(capsys.readouterr().out)["results"]
    assert result["metadata"]["skipped_files"] == [{"path": "locked.py", "reason": "unreadable"}]
    assert result["metadata"]["skipped_count"] == 1
    assert result["errors"] == []


@pytest.mark.parametrize("fmt", ["table", "markdown", "json"])
def test_output_without_skipped_files_does_not_mention_them(
    tmp_path: Path, capsys, fmt: str
) -> None:
    (tmp_path / "ok.py").write_text("x = 1\n")
    (tmp_path / "node_modules").mkdir()
    assert main(["scan", "ml", str(tmp_path), "-f", fmt]) == 0
    out = capsys.readouterr().out
    for text in ("Skipped ", "skipped_files", "skipped_count", "ignored_count"):
        assert text not in out


@pytest.mark.asyncio
@pytest.mark.parametrize("summary", [False, True])
async def test_mcp_markdown(project: Path, summary: bool) -> None:
    from argus.server import call_tool

    out = await call_tool("scan_ml", {"target": str(project), "summary": summary})
    assert NOTE in out[0].text


# ── Scanners with their own file handling ─────────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["app.js", ".github/workflows/ci.yml", "README.md"])
async def test_malware_checks_report_files_they_cannot_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    (tmp_path / "ok.py").write_text("x = 1\n")
    file = tmp_path / name
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text("on: push\n")
    _deny_read(monkeypatch, file.name)
    result = await run_malware_scan(str(tmp_path))
    assert _reasons(result.metadata) == {name: "unreadable"}


@pytest.mark.asyncio
@pytest.mark.parametrize("reads", [2, 3, 4])
async def test_malware_checks_report_files_that_become_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reads: int
) -> None:
    """The rule scan has read the file; a later check finds it locked."""
    (tmp_path / "app.js").write_text("const x = 1;\n")
    _deny_read(monkeypatch, "app.js", after=reads)
    result = await run_malware_scan(str(tmp_path))
    assert _reasons(result.metadata) == {"app.js": "unreadable"}


@pytest.mark.asyncio
async def test_malware_markdown_walk_reports_depth_and_symlinks(tmp_path: Path) -> None:
    (tmp_path / "ok.py").write_text("x = 1\n")
    deep = tmp_path.joinpath(*["d"] * 17)
    deep.mkdir(parents=True)
    _symlink(tmp_path / "README.md", tmp_path / "elsewhere.md")
    result = await run_malware_scan(str(tmp_path))
    assert _reasons(result.metadata) == {"/".join(["d"] * 17): "too-deep", "README.md": "symlink"}


@pytest.mark.asyncio
async def test_pii_scan_reports_large_and_unreadable_data_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "big.csv").write_text("x" * (_MAX_FILE + 1))
    (tmp_path / "at_limit.csv").write_text("x" * _MAX_FILE)
    (tmp_path / "locked.csv").write_text("x")
    _deny_read(monkeypatch, "locked.csv")
    result = await run_pii_scan(str(tmp_path))
    assert _reasons(result.metadata) == {"big.csv": "too-large", "locked.csv": "unreadable"}


@pytest.mark.asyncio
@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
async def test_pii_scan_does_not_block_on_a_fifo(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "data.csv")
    for target in (tmp_path, tmp_path / "data.csv"):
        result = await run_pii_scan(str(target))
        assert _reasons(result.metadata) == {"data.csv": "not-a-regular-file"}


@pytest.mark.asyncio
@pytest.mark.parametrize("scan", [run_pii_scan, run_malware_scan])
async def test_missing_target_is_an_error_not_a_skipped_file(tmp_path: Path, scan) -> None:
    result = await scan(str(tmp_path / "gone.csv"))
    assert result.errors
    assert "skipped_files" not in result.metadata


# ── argus review ──────────────────────────────────────────────────────────────


def _review(repo: Path):
    empty = AsyncMock(return_value=[])
    return (
        patch("argus.tools.review.run_all_secrets", new=empty),
        patch("argus.tools.review.run_all_sast", new=empty),
    )


@pytest.mark.asyncio
async def test_review_lists_changed_symlinks(repo: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside.py"
    outside.write_text("eval(user)\n")
    (repo / "folder").mkdir()
    _symlink(repo / "out.py", outside)
    _symlink(repo / "dangling.py", repo / "missing.py")
    _symlink(repo / "dangling_out.py", tmp_path / "missing.py")
    _symlink(repo / "dir_link", repo / "folder", directory=True)
    (repo / "tracked.py").write_text("x = 2\n")
    (repo / "node_modules").mkdir()
    (repo / "node_modules" / "a.js").write_text("x")
    secrets, sast = _review(repo)
    with secrets, sast:
        report = await run_review(str(repo))
    metadata = report.results[0].metadata
    assert metadata["files"] == ["tracked.py"]
    assert _reasons(metadata) == {
        "out.py": "outside-root",
        "dangling.py": "symlink",
        "dangling_out.py": "outside-root",
        "dir_link": "symlink",
    }
    assert metadata["ignored_count"] == 1


@pytest.mark.asyncio
async def test_review_with_only_a_nested_repository(repo: Path) -> None:
    nested = repo / "nested"
    nested.mkdir()
    _git(nested, "init", "-q")
    (nested / "a.py").write_text("x = 1\n")
    _git(nested, "add", ".")
    _git(nested, "commit", "-qm", "nested")
    report = await run_review(str(repo))
    metadata = report.results[0].metadata
    assert _reasons(metadata) == {"nested": "not-a-regular-file"}
    assert metadata["message"] == "None of the changed files could be reviewed (vs HEAD)."


def test_review_does_not_list_deleted_files(repo: Path) -> None:
    from argus_languages.skipped import SkipLog

    (repo / "new.py").write_text("x = 1\n")
    _git(repo, "add", "new.py")
    (repo / "new.py").unlink()
    log = SkipLog()
    _, files = list_changed_files(repo, staged=True, skipped=log)
    assert files == []
    assert log.to_metadata() == {}


# ── Report processing ─────────────────────────────────────────────────────────


def _result(*paths: str, tool: str = "argus-languages") -> ScanResult:
    files = [{"path": p, "reason": "unreadable"} for p in paths]
    metadata = {"skipped_files": files, "skipped_count": len(files), "ignored_count": 0}
    return ScanResult(tool=tool, scan_type=ScanType.SAST, target=".", metadata=metadata)


def test_policy_exclude_paths_apply_to_skipped_files() -> None:
    policy = PolicyConfig(exclude_paths=["tests/**"])
    report = {"results": [_result("tests/a.py", "src/b.py").to_dict()]}
    metadata = apply_policy(report, policy)["results"][0]["metadata"]
    assert _reasons(metadata) == {"src/b.py": "unreadable"}
    assert metadata["skipped_count"] == 1

    report = {"results": [_result("tests/a.py").to_dict()]}
    assert apply_policy(report, policy)["results"][0]["metadata"] == {}


def test_paths_file_scan_keeps_every_skipped_file(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    results = []
    for name in ("a.py", "b.py"):
        (tmp_path / "src" / name).write_text("x\n")
        batch = [_result(name)]
        rebase_finding_paths(batch, str(tmp_path / "src" / name), str(tmp_path))
        results.extend(batch)
    (merged,) = merge_results_by_tool(results)
    assert _reasons(merged.metadata) == {"src/a.py": "unreadable", "src/b.py": "unreadable"}
    assert merged.metadata["skipped_count"] == 2


def test_hashed_report_does_not_show_skipped_paths() -> None:
    report = {"target": ".", "results": [_result("customers/acme.py").to_dict()]}
    assert "acme" not in json.dumps(sanitize_report(report, hash_paths=True))
    assert _reasons(report["results"][0]["metadata"]) == {"customers/acme.py": "unreadable"}
