"""Helpers several topics share."""
from __future__ import annotations

from datetime import date

SOON = 180          # days before an end date that a warning starts


def ago(d: date, today: date) -> str:
    n = (today - d).days
    if abs(n) < 60:
        return f"{abs(n)} days {'ago' if n >= 0 else 'from now'}"
    months = round(abs(n) / 30.4)
    return f"{months} months {'ago' if n >= 0 else 'from now'}"


def names(units: list[str], limit: int = 4) -> str:
    shown = ", ".join(units[:limit])
    return shown + (f" +{len(units) - limit} more" if len(units) > limit else "")
