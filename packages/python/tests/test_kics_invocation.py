"""KICS must not run from the scan root.

KICS 2.x deadlocks when its working directory is the scan root and that root
holds a .terraform folder, so Argus runs it from its temp dir with an absolute
target path.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import pytest

from argus.tools import ansible, terraform


@pytest.mark.parametrize(
    ("module", "runner"),
    [(terraform, "run_kics_terraform"), (ansible, "run_kics_ansible")],
)
def test_kics_runs_outside_the_scan_root(module, runner, tmp_path, monkeypatch):
    (tmp_path / ".terraform").mkdir()
    (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(module, "is_tool_available", lambda name: True)

    calls = []

    async def fake_run_command(cmd, cwd=None, timeout=300, env=None):
        calls.append((cmd, cwd))
        return 0, "", ""

    monkeypatch.setattr(module, "run_command", fake_run_command)

    asyncio.run(getattr(module, runner)("."))

    assert len(calls) == 1
    cmd, cwd = calls[0]
    target = cmd[cmd.index("--path") + 1]
    assert os.path.isabs(target)
    assert Path(target) == tmp_path.resolve()
    assert cwd is not None
    assert Path(cwd).resolve() != tmp_path.resolve()
