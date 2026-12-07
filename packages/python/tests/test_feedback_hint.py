from __future__ import annotations

from pathlib import Path

import pytest

from argus import feedback_hint
from argus.feedback_hint import WEEK_SECONDS, should_show

NOW = 10 * WEEK_SECONDS
BASE = dict(stdout_tty=True, stderr_tty=True, fmt="markdown", now=NOW, last_shown=None)


def test_shows_on_first_interactive_scan() -> None:
    assert should_show({}, **BASE)
    assert should_show({}, **{**BASE, "fmt": "table"})


def test_at_most_once_a_week() -> None:
    assert not should_show({}, **{**BASE, "last_shown": NOW - WEEK_SECONDS + 1})
    assert should_show({}, **{**BASE, "last_shown": NOW - WEEK_SECONDS})


@pytest.mark.parametrize("env", [{"CI": "true"}, {"GITHUB_ACTIONS": "true"}, {"ARGUS_NO_FEEDBACK": "1"}])
def test_never_in_ci_or_when_turned_off(env: dict[str, str]) -> None:
    assert not should_show(env, **BASE)


def test_zero_and_false_do_not_turn_it_off() -> None:
    assert should_show({"ARGUS_NO_FEEDBACK": "0", "CI": "false"}, **BASE)


@pytest.mark.parametrize(
    "change",
    [{"stdout_tty": False}, {"stderr_tty": False}, {"fmt": "json"}, {"fmt": "sarif"}],
)
def test_never_for_piped_or_machine_output(change: dict[str, object]) -> None:
    assert not should_show({}, **{**BASE, **change})


def test_maybe_show_writes_state_and_never_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    monkeypatch.setattr("sys.stderr.isatty", lambda: True)
    env = {"XDG_CACHE_HOME": str(tmp_path)}
    feedback_hint.maybe_show("markdown", env)
    assert feedback_hint.FEEDBACK_URL in capsys.readouterr().err
    assert (tmp_path / "argus" / "feedback-hint").exists()
    feedback_hint.maybe_show("markdown", env)  # shown this week already
    assert capsys.readouterr().err == ""
    (tmp_path / "argus" / "feedback-hint").write_text("not a number")
    feedback_hint.maybe_show("markdown", {"XDG_CACHE_HOME": "/nonexistent/\0bad"})  # no raise
