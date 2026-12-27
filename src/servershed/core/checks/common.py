"""Helpers several topics share."""
from __future__ import annotations

from datetime import date, datetime
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from . import Facts

SOON = 180          # days before an end date that a warning starts


def ago(d: date, today: date) -> str:
    n = (today - d).days
    if abs(n) < 60:
        return f"{abs(n)} days {'ago' if n >= 0 else 'from now'}"
    months = round(abs(n) / 30.4)
    return f"{months} months {'ago' if n >= 0 else 'from now'}"


def when(at: datetime) -> str:
    return f"{at.astimezone():%d %b %H:%M}"


def names(units: list[str], limit: int = 4) -> str:
    shown = ", ".join(units[:limit])
    return shown + (f" +{len(units) - limit} more" if len(units) > limit else "")


def path_versions(r: "Facts", key: str) -> list[tuple[str, str]]:
    """Facts "<path> <version>" -> (path, version)."""
    out = []
    for line in r.all(key):
        path, _, ver = line.rpartition(" ")
        if path and ver:
            out.append((path, ver))
    return out
