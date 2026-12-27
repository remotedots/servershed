"""The line below the main panel: what is being refreshed for the selected asset (left) and
how old the shown results are (right)."""
from __future__ import annotations

from datetime import datetime

from textual.app import ComposeResult
from textual.containers import Horizontal
from textual.widgets import Static

from ..core import known, sites
from ..core.collect import ProbeResult
from ..core.inventory import Asset
from .detail import when


def updated_at(asset: Asset, r: ProbeResult | None) -> datetime | None:
    """The newest probe's time; without a probe (external assets) the oldest site check's."""
    if asset.probes:
        return r.at if r else None
    checked = sites.current(known.sites_of(asset)).values()
    return min((s.at for s in checked if s.at), default=None)


class StatusBar(Horizontal):
    def compose(self) -> ComposeResult:
        yield Static(id="status-busy", markup=False)
        yield Static(id="status-updated", markup=False)

    def show(self, asset: Asset, r: ProbeResult | None, probing: str | None,
             checking: tuple[int, int] | None) -> None:
        """`probing`: what a running probe is doing; `checking`: sites done, of how many."""
        busy = [probing, f"checking sites {checking[0]}/{checking[1]}…" if checking else None]
        at = updated_at(asset, r)
        self.query_one("#status-busy", Static).update(" · ".join(b for b in busy if b))
        self.query_one("#status-updated", Static).update(f"last updated {when(at)}" if at else "")
