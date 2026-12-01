"""Copy text to the clipboard: the desktop's (xclip / xsel / wl-copy) and, inside tmux,
tmux's paste buffer (prefix + ] pastes it into any pane).

Textual's own copy_to_clipboard (OSC 52) is only the fallback: tmux drops it unless
`set-clipboard on`, and VTE terminals (xfce4-terminal, GNOME Terminal) ignore it.
"""
from __future__ import annotations

import os
import shutil
import subprocess

# first one that exists wins; Wayland first when the session is Wayland
_TOOLS = [
    ("wl-copy", ["wl-copy"], "WAYLAND_DISPLAY"),
    ("xclip", ["xclip", "-selection", "clipboard"], "DISPLAY"),
    ("xsel", ["xsel", "--clipboard", "--input"], "DISPLAY"),
]


def _feed(argv: list[str], text: str) -> bool:
    try:
        # xclip / xsel stay in the background to serve the selection: no pipes kept open
        p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        p.communicate(text.encode(), timeout=2)
        return p.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def copy(text: str) -> list[str]:
    """Copy text; returns where it went (empty: nowhere, use OSC 52)."""
    out = []
    for name, argv, env in _TOOLS:
        if os.environ.get(env) and shutil.which(argv[0]) and _feed(argv, text):
            out.append("clipboard")
            break
    if os.environ.get("TMUX") and shutil.which("tmux"):
        if subprocess.run(["tmux", "set-buffer", "--", text], check=False,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            out.append("tmux buffer")
    return out
