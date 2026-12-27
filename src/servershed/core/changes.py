"""What changed on an asset between saved probes. Worked out from the results each time, not
stored: a better comparison or a newly tracked fact applies to older results too.

To track another fact, add a line to TRACKED. Knows neither the database nor the screen."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterator

from .checks.common import path_versions, when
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
class Versions:
    """A fact with one version per path ("wordpress=/srv/www/example.org 7.0.9"), each path
    compared like a Value. Paths that appear or go are no change."""
    key: str
    label: str
    kinds: frozenset[Kind] = frozenset(Kind)

    def find(self, probes: list[ProbeResult]) -> Iterator[Change]:
        old: dict[str, str] = {}
        for r in probes:
            for path, new in path_versions(r, self.key):
                if path in old and new != old[path]:
                    yield Change(r.at, f"{self.label} {path}", f"{old[path]} → {new}")
                old[path] = new


@dataclass(frozen=True)
class Reboot:
    """The host started after the check before this one (however many times)."""
    kinds: frozenset[Kind] = frozenset({Kind.vps})

    def find(self, probes: list[ProbeResult]) -> Iterator[Change]:
        for old, r in zip(probes, probes[1:]):
            uptime = r.get("uptime_s") or ""
            if not uptime.isdigit():
                continue
            # the probe read the uptime at some point while it ran: take its start
            started = r.at - timedelta(seconds=r.seconds + int(uptime))
            if started > old.at:
                yield Change(r.at, "rebooted", f"up since {when(started)}")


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
    Reboot(),
    Value("kernel", "kernel", frozenset({Kind.vps})),       # shared: the provider's business
    Value("php_cli", "php cli"),
    Value("php_local", "php local"),
    Versions("wordpress", "wordpress"),
    Versions("drupal", "drupal"),
    Packages(),
]


def changes(asset: Asset, probes: list[ProbeResult]) -> list[Change]:
    """Changes between these successful probes (oldest first), newest first."""
    out = [c for fact in TRACKED if asset.kind in fact.kinds for c in fact.find(probes)]
    return sorted(out, key=lambda c: c.at, reverse=True)
