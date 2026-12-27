"""The line below the main panel, about the selected asset: what is being refreshed, or else
why the last probe failed (left), and how old the shown details are (right)."""
from __future__ import annotations

from datetime import datetime

from textual.app import ComposeResult
from textual.containers import Horizontal
from textual.widgets import Static

from ..core import known, sites
from ..core.collect import ProbeResult
from ..core.inventory import Asset
from .detail import when


def updated_at(asset: Asset, last_good: ProbeResult | None) -> datetime | None:
    """The newest successful probe's time, as that is what's shown; without a probe
    (external assets) the oldest site check's."""
    if asset.probes:
        return last_good.at if last_good else None
    checked = sites.current(known.sites_of(asset)).values()
    return min((s.at for s in checked if s.at), default=None)


class StatusBar(Horizontal):
    def compose(self) -> ComposeResult:
        yield Static(id="status-busy", markup=False)
        yield Static(id="status-updated", markup=False)

    def show(self, asset: Asset, r: ProbeResult | None, last_good: ProbeResult | None,
             probing: str | None, checking: tuple[int, int] | None) -> None:
        """`r`: the newest probe, `last_good`: the newest successful one; `probing`: what a
        running probe is doing; `checking`: sites done, of how many."""
        busy = [probing, f"checking sites {checking[0]}/{checking[1]}…" if checking else None]
        left = " · ".join(b for b in busy if b)
        failed = not left and r is not None and not r.ok
        if failed:
            # only ssh's reason ("ssh: connect to host … port 22: Connection timed out"):
            # it comes last, where a narrow panel would cut it off
            left = f"probe failed: {(r.error or 'unknown').rsplit(': ', 1)[-1]}"
        at = updated_at(asset, last_good)
        self.query_one("#status-busy", Static).update(left)
        self.query_one("#status-busy", Static).set_class(failed, "failed")
        self.query_one("#status-updated", Static).update(f"last updated {when(at)}" if at else "")
