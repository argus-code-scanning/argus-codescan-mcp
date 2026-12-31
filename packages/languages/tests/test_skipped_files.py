"""Files a scan could not look at are listed with a reason (#420)."""

from __future__ import annotations

import json
import os
import re
import socket
from pathlib import Path

import pytest

from argus_languages.cli import main
from argus_languages.scanner import scan_path
from argus_languages.skipped import MAX_SCAN_DEPTH, SKIP_REASONS, SkipLog, skipped_line

NPM_SKIPPED = Path(__file__).parents[2] / "npm" / "src" / "scanners" / "skipped.ts"
EVAL = "eval(user)\n"


def _skipped(target: Path) -> dict[str, str]:
    metadata = scan_path(target).metadata
    files = metadata.get("skipped_files", [])
    assert metadata.get("skipped_count", 0) == len(files)
    return {item["path"]: item["reason"] for item in files}


def _symlink(link: Path, target: Path, *, directory: bool = False) -> None:
    try:
        link.symlink_to(target, target_is_directory=directory)
    except OSError:
        pytest.skip("symlinks are not available")


def _deny(monkeypatch: pytest.MonkeyPatch, method: str, name: str, after: int = 0) -> None:
    """Make a Path method fail for one file or folder name, from call number ``after`` on."""
    original = getattr(Path, method)
    calls = {"n": 0}

    def wrapper(self: Path, *args, **kwargs):
        if self.name == name:
            calls["n"] += 1
            if calls["n"] > after:
                raise PermissionError(13, "Permission denied", str(self))
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, method, wrapper)


def test_nothing_skipped_leaves_the_metadata_alone(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(EVAL)
    (tmp_path / "node_modules").mkdir()
    assert set(scan_path(tmp_path).metadata) == {"files_scanned", "languages"}


def test_unreadable_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "ok.py").write_text(EVAL)
    (tmp_path / "locked.py").write_text(EVAL)
    _deny(monkeypatch, "read_text", "locked.py")
    assert _skipped(tmp_path) == {"locked.py": "unreadable"}


def test_only_unreadable_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "locked.py").write_text(EVAL)
    _deny(monkeypatch, "read_text", "locked.py")
    assert _skipped(tmp_path) == {"locked.py": "unreadable"}
    assert _skipped(tmp_path / "locked.py") == {"locked.py": "unreadable"}


def test_file_that_becomes_unreadable_is_not_counted_as_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "ok.py").write_text(EVAL)
    (tmp_path / "gone.py").write_text(EVAL)
    _deny(monkeypatch, "read_text", "gone.py", after=1)  # discovery reads it, the scan can't
    metadata = scan_path(tmp_path).metadata
    assert metadata["skipped_files"] == [{"path": "gone.py", "reason": "unreadable"}]
    assert metadata["files_scanned"] == 1
    assert metadata["languages"] == {"python": 1}


@pytest.mark.parametrize("folder", ["locked", "bin"])
def test_unreadable_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, folder: str) -> None:
    (tmp_path / "ok.py").write_text(EVAL)
    (tmp_path / folder).mkdir()
    _deny(monkeypatch, "iterdir", folder)
    assert _skipped(tmp_path) == {folder: "unreadable"}


@pytest.mark.skipif(
    os.name == "nt" or getattr(os, "geteuid", lambda: 0)() == 0,
    reason="needs POSIX permissions and a normal user",
)
def test_unreadable_with_real_permissions(tmp_path: Path) -> None:
    (tmp_path / "ok.py").write_text(EVAL)
    (tmp_path / "locked.py").write_text(EVAL)
    (tmp_path / "locked.py").chmod(0)
    for name, mode in (("no_list", 0o000), ("no_enter", 0o444)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "a.py").write_text(EVAL)
        (tmp_path / name).chmod(mode)
    try:
        assert _skipped(tmp_path) == {
            "locked.py": "unreadable",
            "no_list": "unreadable",
            "no_enter/a.py": "unreadable",
        }
    finally:
        for name in ("no_list", "no_enter"):
            (tmp_path / name).chmod(0o755)


def test_folders_up_to_the_depth_limit_are_scanned(tmp_path: Path) -> None:
    folder = tmp_path
    for _ in range(MAX_SCAN_DEPTH):
        folder = folder / "d"
    (folder / "d").mkdir(parents=True)
    (folder / "last.py").write_text(EVAL)
    (folder / "d" / "deep.py").write_text(EVAL)
    result = scan_path(tmp_path)
    assert {Path(f.file).name for f in result.findings} == {"last.py"}
    too_deep = "/".join(["d"] * (MAX_SCAN_DEPTH + 1))
    assert result.metadata["skipped_files"] == [{"path": too_deep, "reason": "too-deep"}]


def test_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text(EVAL)
    root = tmp_path / "root"
    root.mkdir()
    (root / "ok.py").write_text(EVAL)
    _symlink(root / "link.py", outside / "secret.py")
    _symlink(root / "folder", outside, directory=True)
    _symlink(root / "photo.png", outside / "photo.png")  # never scanned: not listed
    _symlink(root / "node_modules", outside, directory=True)
    result = scan_path(root)
    assert result.metadata["skipped_files"] == [
        {"path": "folder", "reason": "symlink"},
        {"path": "link.py", "reason": "symlink"},
    ]
    assert result.metadata["ignored_count"] == 1
    assert {f.file for f in result.findings} == {"ok.py"}


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
def test_fifo_is_listed_and_does_not_block(tmp_path: Path) -> None:
    (tmp_path / "ok.py").write_text(EVAL)
    os.mkfifo(tmp_path / "pipe.py")
    os.mkfifo(tmp_path / "pipe.png")
    assert _skipped(tmp_path) == {"pipe.py": "not-a-regular-file"}
    assert _skipped(tmp_path / "pipe.py") == {"pipe.py": "not-a-regular-file"}


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX") or os.name == "nt", reason="needs Unix sockets")
def test_socket_is_not_a_regular_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)  # socket paths have a short length limit
    with socket.socket(socket.AF_UNIX) as server:
        server.bind("s.py")
        assert _skipped(tmp_path) == {"s.py": "not-a-regular-file"}


def test_files_that_are_never_scanned_are_not_listed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "ok.py").write_text(EVAL)
    (tmp_path / "photo.png").write_text("x")
    _deny(monkeypatch, "read_text", "photo.png")
    assert _skipped(tmp_path) == {}


@pytest.mark.parametrize("name", ["deploy", "values.yaml", "pod.json"])
def test_file_classified_by_content_is_listed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    (tmp_path / name).write_text("x")
    _deny(monkeypatch, "read_text", name)
    assert _skipped(tmp_path) == {name: "unreadable"}


def test_text_line() -> None:
    assert skipped_line([{}, {"files_scanned": 3}]) == ""
    log = SkipLog()
    log.add("src/a.py", "unreadable")
    one = log.to_metadata()
    assert skipped_line([one, one]) == (
        "Skipped 1 path (not scanned by the built-in scanners): src/a.py (unreadable)"
    )
    for i in range(11):
        log.add(f"f{i:02}.py", "not-a-regular-file")
    line = skipped_line([log.to_metadata()])
    assert line.startswith("Skipped 12 paths (not scanned by the built-in scanners): f00.py (not a")
    assert line.count("regular file") == 10
    assert line.endswith(", +2 more")


def test_text_line_stays_on_one_line() -> None:
    log = SkipLog()
    log.add("a\n\x1b[31mb c.py", "symlink")
    assert "a??[31mb c.py (symlink)" in skipped_line([log.to_metadata()])


def test_cli_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    (tmp_path / "ok.py").write_text("x = 1\n")
    assert main(["scan", str(tmp_path)]) == 0
    assert capsys.readouterr().out == "No findings.\n"

    (tmp_path / "locked.py").write_text(EVAL)
    _deny(monkeypatch, "read_text", "locked.py")
    assert main(["scan", str(tmp_path)]) == 0
    assert capsys.readouterr().out == (
        "No findings.\n"
        "Skipped 1 path (not scanned by the built-in scanners): locked.py (unreadable)\n"
    )
    assert main(["scan", str(tmp_path), "--format", "json"]) == 0
    metadata = json.loads(capsys.readouterr().out)["metadata"]
    assert metadata["skipped_files"] == [{"path": "locked.py", "reason": "unreadable"}]
    assert metadata["skipped_count"] == 1


@pytest.mark.skipif(not NPM_SKIPPED.exists(), reason="needs the repository checkout")
def test_same_reasons_and_depth_limit_as_npm() -> None:
    source = NPM_SKIPPED.read_text(encoding="utf-8")
    depth = re.search(r"MAX_SCAN_DEPTH = (\d+);", source)
    reasons = re.search(r"SKIP_REASONS = \[(.*?)\] as const", source, re.S)
    assert depth and reasons
    assert int(depth.group(1)) == MAX_SCAN_DEPTH
    assert tuple(re.findall(r'"([\w-]+)"', reasons.group(1))) == SKIP_REASONS
