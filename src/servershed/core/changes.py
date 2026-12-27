"""What changed on an asset between saved probes. Worked out from the results each time, not
stored: a better comparison or a newly tracked fact applies to older results too.

To track another fact, add a line to TRACKED. Knows neither the database nor the screen."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterator

from .checks.updates.rule import Update, pending, summary
from .collect import ProbeResult
from .inventory import Asset, Kind

WINDOW = timedelta(days=7)


@dataclass(frozen=True)
class Change:
    at: datetime        # the check that first saw it; it happened after the one before
    text: str           # what changed: "kernel", "updated nginx"
    detail: str         # from what to what: "1.0 → 1.1"


@dataclass(frozen=True)
class Value:
    """A fact with one value: label, "old → new". Only its first word counts ("8.4.29 cli").
    Skipped where it's missing, and compared again once it's back."""
    key: str
    label: str
    kinds: frozenset[Kind] = frozenset(Kind)

    def find(self, probes: list[ProbeResult]) -> Iterator[Change]:
        old = None
        for r in probes:
            new = (r.get(self.key) or "").partition(" ")[0]
            if not new:
                continue
            if old and new != old:
                yield Change(r.at, self.label, f"{old} → {new}")
            old = new


@dataclass(frozen=True)
class Packages:
    """Package updates: one was pending and no longer is, or is pending again from a newer
    installed version. (Removing the package looks the same.) One line per check."""
    kinds: frozenset[Kind] = frozenset({Kind.vps})

    def find(self, probes: list[ProbeResult]) -> Iterator[Change]:
        old: list[Update] | None = None
        for r in probes:
            new = pending(r)
            if r.get("apt_upgradable") != str(len(new)):
                continue                # apt failed, or an older probe that only counted
            now = {u.name: u for u in new}
            done = [u if u.name not in now else u._replace(new=now[u.name].old)
                    for u in old or [] if u.name not in now or now[u.name].old != u.old]
            if len(done) == 1:
                yield Change(r.at, f"updated {done[0].name}", done[0].versions)
            elif done:
                yield Change(r.at, f"{len(done)} packages updated", summary(done))
            old = new


TRACKED = [
    Value("kernel", "kernel", frozenset({Kind.vps})),       # shared: the provider's business
    Value("php_cli", "php cli"),
    Value("php_local", "php local"),
    Packages(),
]


def changes(asset: Asset, probes: list[ProbeResult]) -> list[Change]:
    """Changes between these successful probes (oldest first), newest first."""
    out = [c for fact in TRACKED if asset.kind in fact.kinds for c in fact.find(probes)]
    return sorted(out, key=lambda c: c.at, reverse=True)
