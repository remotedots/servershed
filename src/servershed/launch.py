"""Start the TUI in its own tmux session (default when tmux is installed), so `s` can
open ssh in a pane below. --no-tmux, or already being inside tmux: this terminal.

After a crash the pane stays open (tmux remain-on-exit failed) so the error is readable;
the next start replaces that dead session.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

SESSION = "servershed"
TARGET = f"={SESSION}"         # a session (attach, has-session, kill-session)
PANE = f"={SESSION}:"          # its pane (set-option, display-message take a pane target)


def wants_tmux(no_tmux: bool, env: dict[str, str] | None = None) -> bool:
    env = os.environ if env is None else env
    return not no_tmux and not env.get("TMUX") and shutil.which("tmux") is not None


def inner_argv(inventory: Path, dev: bool) -> list[str]:
    """What runs inside the session: this same servershed, without tmux."""
    argv = [sys.executable, "-m", "servershed", "-i", str(inventory.resolve()), "tui", "--no-tmux"]
    return argv + ["--dev"] if dev else argv


def new_session(argv: list[str], cwd: Path, cols: int, lines: int) -> list[list[str]]:
    """A fresh session at the terminal's size: no status bar (the app has its footer),
    the terminal titled "servershed" (this session only), the pane kept after a failed
    exit. One tmux call, so even an instant crash can't happen before remain-on-exit is
    set; then attach."""
    return [
        ["tmux", "new-session", "-d", "-s", SESSION, "-c", str(cwd),
         "-x", str(cols), "-y", str(lines), *argv,
         ";", "set-option", "-t", PANE, "status", "off",
         ";", "set-option", "-t", PANE, "set-titles", "on",
         ";", "set-option", "-t", PANE, "set-titles-string", SESSION,
         ";", "set-option", "-w", "-t", PANE, "remain-on-exit", "failed"],
        ["tmux", "attach-session", "-t", TARGET],
    ]


def _tmux(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["tmux", *args], capture_output=True, text=True)


def start(inventory: Path, dev: bool) -> None:
    """Attach to a running session, or start one; replaces this process with tmux."""
    if _tmux("has-session", "-t", TARGET).returncode == 0:
        if _tmux("display-message", "-p", "-t", PANE, "#{pane_dead}").stdout.strip() != "1":
            os.execvp("tmux", ["tmux", "attach-session", "-t", TARGET])
        _tmux("kill-session", "-t", TARGET)          # crashed last time: start over
    size = shutil.get_terminal_size()
    create, attach = new_session(inner_argv(inventory, dev), Path.cwd(), size.columns, size.lines)
    subprocess.run(create, check=True)
    os.execvp("tmux", attach)
