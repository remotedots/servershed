"""Where servershed keeps what it remembers between runs. Real data: outside the repo."""
from __future__ import annotations

import os
from pathlib import Path


def state_dir() -> Path:
    base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    return base / "servershed"
