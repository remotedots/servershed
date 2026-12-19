"""Starting the TUI: own tmux session or this terminal (launch.py)."""
import sys
from pathlib import Path

import pytest
from support import ROOT

from servershed import __main__ as cli
from servershed import launch


def test_inner_command_is_this_servershed_without_tmux(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert launch.inner_argv(Path("inventory.yaml"), dev=False) == [
        sys.executable, "-m", "servershed", "-i", str(tmp_path / "inventory.yaml"), "tui", "--no-tmux"]
    assert launch.inner_argv(Path("inventory.yaml"), dev=True)[-1] == "--dev"


def test_new_session_without_status_bar_titled_keeps_a_failed_pane(tmp_path):
    create, attach = launch.new_session(["app"], tmp_path, 120, 40)
    assert create == ["tmux", "new-session", "-d", "-s", "servershed", "-c", str(tmp_path),
                      "-x", "120", "-y", "40", "app",
                      ";", "set-option", "-t", "=servershed:", "status", "off",
                      ";", "set-option", "-t", "=servershed:", "set-titles", "on",
                      ";", "set-option", "-t", "=servershed:", "set-titles-string", "servershed",
                      ";", "set-option", "-w", "-t", "=servershed:", "remain-on-exit", "failed"]
    assert attach == ["tmux", "attach-session", "-t", "=servershed"]


def test_tmux_only_when_installed_not_inside_tmux_and_not_switched_off(monkeypatch):
    monkeypatch.setattr(launch.shutil, "which", lambda name: "/usr/bin/tmux")
    assert launch.wants_tmux(False, env={})
    assert not launch.wants_tmux(True, env={})
    assert not launch.wants_tmux(False, env={"TMUX": "/tmp/tmux-1000/default,1,0"})
    monkeypatch.setattr(launch.shutil, "which", lambda name: None)
    assert not launch.wants_tmux(False, env={})


def test_cli_starts_tmux_with_dev_flag_before_or_after_tui(monkeypatch):
    calls = []
    monkeypatch.setattr(launch, "wants_tmux", lambda no_tmux: not no_tmux)
    monkeypatch.setattr(launch, "start", lambda inv, dev: calls.append(dev) or sys.exit(0))
    inv = str(ROOT / "inventory.example.yaml")
    for argv in (["--dev"], ["tui", "--dev"], ["tui"]):
        monkeypatch.setattr("sys.argv", ["servershed", "-i", inv, *argv])
        with pytest.raises(SystemExit):
            cli.main()
    assert calls == [True, True, False]


def test_bad_inventory_fails_before_tmux(monkeypatch, tmp_path):
    bad = tmp_path / "inventory.yaml"
    bad.write_text("clients: [{name: x, assets: [{name: a, kind: nope}]}]\n")
    monkeypatch.setattr(launch, "start", lambda *a: pytest.fail("tmux started"))
    monkeypatch.setattr("sys.argv", ["servershed", "-i", str(bad)])
    with pytest.raises(ValueError, match="kind"):
        cli.main()
