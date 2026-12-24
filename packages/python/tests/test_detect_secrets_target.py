"""detect-secrets must find secrets wherever the target is, not only in the current repository."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from argus.tools import secrets as secrets_mod
from argus.tools.secrets import (
    _detect_secrets_display_path,
    _detect_secrets_invocation,
    run_detect_secrets,
)

AWS_LINE = 'aws_key = "AKIAIOSFODNN7EXAMPLE"\n'


def _git_repo(path: Path) -> Path:
    (path / ".git").mkdir(parents=True)
    return path


def test_folder_in_repo_runs_from_repo_root(tmp_path):
    repo = _git_repo(tmp_path / "repo")
    (repo / "sub").mkdir()

    assert _detect_secrets_invocation(str(repo)) == (str(repo.resolve()), ".", False)
    assert _detect_secrets_invocation(str(repo / "sub")) == (str(repo.resolve()), "sub", False)


def test_file_in_repo_is_passed_relative_to_repo_root(tmp_path):
    repo = _git_repo(tmp_path / "repo")
    (repo / "sub").mkdir()
    (repo / "sub" / "a.py").write_text(AWS_LINE)

    assert _detect_secrets_invocation(str(repo / "sub" / "a.py")) == (
        str(repo.resolve()),
        "sub/a.py",
        False,
    )


def test_folder_outside_git_scans_all_files(tmp_path):
    (tmp_path / "plain").mkdir()
    cwd, path, all_files = _detect_secrets_invocation(str(tmp_path / "plain"))
    assert (cwd, path, all_files) == (str((tmp_path / "plain").resolve()), ".", True)


def test_missing_target_is_left_alone():
    assert _detect_secrets_invocation("/no/such/argus/path") == (None, "/no/such/argus/path", False)


def test_display_path_is_under_the_target(tmp_path):
    repo = _git_repo(tmp_path / "repo")
    (repo / "sub").mkdir()
    root = str(repo.resolve())

    assert _detect_secrets_display_path(str(repo / "sub"), root, "sub/a.py") == str(
        repo / "sub" / "a.py"
    )
    assert _detect_secrets_display_path(str(repo), root, "sub/a.py") == str(repo / "sub" / "a.py")


def test_display_path_keeps_a_relative_target_relative(tmp_path, monkeypatch):
    repo = _git_repo(tmp_path / "repo")
    monkeypatch.chdir(repo)
    assert _detect_secrets_display_path(".", str(repo.resolve()), "config.js") == "config.js"


async def test_run_uses_target_root_and_maps_paths(tmp_path, monkeypatch):
    repo = _git_repo(tmp_path / "repo")
    (repo / "sub").mkdir()
    calls = []

    async def fake_run_command(cmd, cwd=None, timeout=300, env=None):
        calls.append((cmd, cwd))
        out = {"results": {"sub/a.py": [{"type": "AWSKeyDetector", "line_number": 1}]}}
        return 0, json.dumps(out), ""

    monkeypatch.setattr(secrets_mod, "is_tool_available", lambda name: True)
    monkeypatch.setattr(secrets_mod, "run_command", fake_run_command)

    result = await run_detect_secrets(str(repo / "sub"))

    assert calls == [(["detect-secrets", "scan", "sub"], str(repo.resolve()))]
    assert [(f.file, f.line, f.rule_id) for f in result.findings] == [
        (str(repo / "sub" / "a.py"), 1, "AWSKeyDetector")
    ]


async def test_run_outside_git_skips_vendor_folders(tmp_path, monkeypatch):
    calls = []

    async def fake_run_command(cmd, cwd=None, timeout=300, env=None):
        calls.append(cmd)
        return 0, json.dumps({"results": {}}), ""

    monkeypatch.setattr(secrets_mod, "is_tool_available", lambda name: True)
    monkeypatch.setattr(secrets_mod, "run_command", fake_run_command)

    await run_detect_secrets(str(tmp_path))

    cmd = calls[0]
    assert cmd[:3] == ["detect-secrets", "scan", "."]
    assert "--all-files" in cmd
    skip = cmd[cmd.index("--exclude-files") + 1]
    assert "node_modules" in skip and ".venv" in skip


@pytest.mark.skipif(shutil.which("detect-secrets") is None, reason="detect-secrets not installed")
@pytest.mark.parametrize("layout", ["repo", "repo-subfolder", "plain"])
async def test_real_detect_secrets_finds_key_from_another_directory(tmp_path, monkeypatch, layout):
    project = tmp_path / "project"
    target = project / "sub" if layout == "repo-subfolder" else project
    target.mkdir(parents=True)
    (target / "config.py").write_text(AWS_LINE)
    if layout != "plain":
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@t",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@t",
        }
        subprocess.run(["git", "init", "-q"], cwd=project, check=True)
        subprocess.run(["git", "add", "."], cwd=project, check=True)
        subprocess.run(["git", "commit", "-qm", "init"], cwd=project, check=True, env=env)

    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    result = await run_detect_secrets(str(target))

    assert any("AWS" in f.rule_id and f.file == str(target / "config.py") for f in result.findings)
